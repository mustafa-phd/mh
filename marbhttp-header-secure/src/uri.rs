//! Zero-copy, allocation-free RFC 9112 §3.2 request-target and RFC 3986 authority parser.
//!
//! ```
//! use marbhttp_header_secure::uri::{parse_authority_bytes, parse_target_bytes, HostKind, TargetForm};
//! let t = parse_target_bytes(b"/items/42?sort=asc&limit=10").unwrap();
//! assert_eq!((t.form(), t.path_slice(b"/items/42?sort=asc&limit=10"), t.query_slice(b"/items/42?sort=asc&limit=10")), (TargetForm::Origin, Some(b"/items/42".as_slice()), Some(b"sort=asc&limit=10".as_slice())));
//! let a = parse_authority_bytes(b"[::1]:8443").unwrap();
//! assert_eq!((a.kind(), a.host_slice(b"[::1]:8443"), a.host_unbracketed(b"[::1]:8443"), a.port()), (HostKind::Ipv6, b"[::1]".as_slice(), b"::1".as_slice(), Some(8443)));
//! ```

#[cfg(feature = "alloc")]
use alloc::{borrow::Cow, string::String, vec::Vec};

use crate::{
    _swar, bail_if, byte_mask_16, chunk16, doc_enum, doc_struct, ensure, impl_error_display, parse_cl_le19, read_le_u32, read_le_u64, scan_all_16, sink::write_atomic, span_bytes, swar_out4, swar_out8, ByteSink,
    SecureError, SinkOverflow, SliceSink, Span, CF_PCHAR_MASK, CHAR_FLAGS, HEX_LUT_STATIC,
};

const MAX_NORMALIZE_DEPTH: usize = 256;
#[inline(always)]
const fn is_unres(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=')
}
#[inline(always)]
const fn swar_bad_host8(w: u64) -> u64 {
    (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & swar_out8(w, b'-', b'.'))) & 0x8080_8080_8080_8080
}
#[inline(always)]
pub(crate) const fn swar_bad_path_fast8(w: u64) -> u64 {
    (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'-', b'9'))) & 0x8080_8080_8080_8080
}
#[inline(always)]
pub(crate) const fn swar_bad_path_fast4(w: u32) -> u32 {
    (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & swar_out4(w, b'-', b'9'))) & 0x8080_8080
}
#[inline(always)]
fn bad_host(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(b'0').saturating_sub(9)).min(c[i].wrapping_sub(b'-').saturating_sub(1));
    }
    r
}
#[inline(always)]
fn nonzero_mask_16(a: [u8; 16]) -> u16 {
    let mut m = 0u16;
    for (i, &b) in a.iter().enumerate() {
        m |= u16::from(b != 0) << i;
    }
    m
}
#[doc = "Returns a SWAR bitmask for non-fast-pchar bytes in an 8-byte word."]
#[doc(hidden)]
#[inline(always)]
pub const fn _swar_bad_pchar8(w: u64) -> u64 {
    (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & (swar_out8(w, 0x26, 0x3f) | _swar::word_has_mask(w | 0x0202_0202_0202_0202, b'>')) & !_swar::word_has_mask(w, b'_'))) & 0x8080_8080_8080_8080
}
#[inline(always)]
const fn swar_bad_pchar4(w: u32) -> u32 {
    (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & (swar_out4(w, 0x26, 0x3f) | _swar::word_has_mask4(w | 0x0202_0202, b'>')) & !_swar::word_has_mask4(w, b'_'))) & 0x8080_8080
}
#[inline(always)]
fn bad_pchar_byte(b: u8) -> u8 {
    (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(0x26).saturating_sub(25) | if (b | 2) == b'>' { 0xff } else { 0 }).min(b ^ b'_')
}
#[inline(always)]
pub(crate) fn bad_pchar(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        r[i] = bad_pchar_byte(c[i]);
    }
    r
}
#[cfg(target_feature = "avx2")]
#[inline(always)]
fn bad_pchar32(c: &[u8; 32]) -> [u8; 32] {
    let mut r = [0u8; 32];
    for i in 0..32 {
        r[i] = bad_pchar_byte(c[i]);
    }
    r
}
#[cfg(target_feature = "avx2")]
#[inline(always)]
fn byte_mask_32(c: &[u8; 32], target: u8) -> u32 {
    let mut m = 0u32;
    for (i, &b) in c.iter().enumerate() {
        m |= u32::from(b == target) << i;
    }
    m
}
#[cfg(target_feature = "avx2")]
#[inline(always)]
fn is_nonzero32(a: [u8; 32]) -> bool {
    crate::is_nonzero16(crate::or16(*chunk16(&a, 0), *chunk16(&a, 16)))
}
#[inline(always)]
pub(crate) fn parse_port_u16(p: &[u8]) -> Option<u16> {
    (!p.is_empty() && p.len() <= 5).then(|| parse_cl_le19(p).filter(|&n| n <= 65_535).map(|n| n as u16)).flatten()
}
#[inline]
fn parse_port_opt(p: &[u8]) -> Option<Option<u16>> {
    if p.is_empty() {
        Some(None)
    } else {
        parse_port_u16(p).map(Some)
    }
}
#[inline(always)]
fn hex2_ok(s: &[u8], i: usize) -> bool {
    s.get(i + 1..i + 3).is_some_and(|x| (HEX_LUT_STATIC[x[0] as usize] | HEX_LUT_STATIC[x[1] as usize]) != 0xFF)
}
#[inline(always)]
fn hex2_non_ctl(s: &[u8], i: usize) -> bool {
    s.get(i + 1..i + 3).is_some_and(|x| {
        let (hi, lo) = (HEX_LUT_STATIC[x[0] as usize], HEX_LUT_STATIC[x[1] as usize]);
        (hi | lo) != 0xFF && {
            let v = (hi << 4) | lo;
            v >= 0x20 && v != 0x7f
        }
    })
}
#[inline(always)]
fn parse_v4_oct<const LAST: bool>(s: &[u8], i: usize) -> Option<usize> {
    let (l, d0) = (s.len(), s.get(i)?.wrapping_sub(b'0'));
    if d0 > 9 {
        return None;
    }
    let j = i + 1;
    if d0 == 0 || j >= l || s[j] == b'.' {
        return Some(j);
    }
    let d1 = s[j].wrapping_sub(b'0');
    if d1 > 9 {
        return LAST.then_some(j);
    }
    let k = j + 1;
    if k >= l || s[k] == b'.' {
        return Some(k);
    }
    let d2 = s[k].wrapping_sub(b'0');
    if d2 > 9 {
        return LAST.then_some(k);
    }
    ((d0 as u32) * 100 + (d1 as u32) * 10 + (d2 as u32) <= 255).then_some(k + 1)
}
#[inline(always)]
fn scan_ipv4_end(s: &[u8], start: usize) -> Option<usize> {
    let (l, mut i) = (s.len(), start);
    if l - i < 7 {
        return None;
    }
    for _ in 0..3 {
        i = parse_v4_oct::<false>(s, i)?;
        if i >= l || s[i] != b'.' {
            return None;
        }
        i += 1;
    }
    parse_v4_oct::<true>(s, i)
}
/// Validates a canonical dotted-quad IPv4 literal (`0.0.0.0`..`255.255.255.255`, no leading zeros).
#[doc(hidden)]
#[inline]
pub fn _fast_canonical_ipv4(s: &[u8]) -> bool {
    (7..=15).contains(&s.len()) && scan_ipv4_end(s, 0) == Some(s.len())
}
/// Parses an optional numeric port starting at `v[i]` up to EOF (or `/` / `?` when `allow_tail` is true).
#[doc(hidden)]
#[inline(always)]
pub fn _parse_port_tail(v: &[u8], i: usize, allow_tail: bool) -> Option<(Option<u16>, usize)> {
    let rest = &v[i..];
    if allow_tail && rest.len() >= 5 && (rest[4] == b'/' || rest[4] == b'?') {
        let d = read_le_u32(rest, 0).wrapping_sub(0x3030_3030);
        if ((d | d.wrapping_add(0x0606_0606)) & 0xF0F0_F0F0) == 0 {
            return Some((Some(((d & 0xff) * 1000 + ((d >> 8) & 0xff) * 100 + ((d >> 16) & 0xff) * 10 + (d >> 24)) as u16), i + 4));
        }
    }
    let (lim, mut n, mut p) = (rest.len().min(5), 0usize, 0u32);
    while n < lim {
        let d = rest[n].wrapping_sub(b'0');
        if d <= 9 {
            (p, n) = (p * 10 + d as u32, n + 1);
        } else {
            break;
        }
    }
    let end = i + n;
    if end < v.len() && !(allow_tail && (v[end] == b'/' || v[end] == b'?')) {
        return None;
    }
    if n == 0 {
        Some((None, end))
    } else if p > 65_535 {
        None
    } else {
        Some((Some(p as u16), end))
    }
}
#[inline(always)]
const fn swar_bad_ipv6_8(w: u64) -> u64 {
    (w | (swar_out8(w, b'0', b':') & swar_out8(w | _swar::LOWER, b'a', b'f'))) & 0x8080_8080_8080_8080
}
#[inline(always)]
const fn movemask8(m: u64) -> u64 {
    (m >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56
}
#[inline(always)]
fn bad_ipv6_char(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        r[i] = b.wrapping_sub(b'0').saturating_sub(10).min((b | 0x20).wrapping_sub(b'a').saturating_sub(5));
    }
    r
}
#[doc = "Validates IPv6 colon/bad-char bitmasks for an `n`-byte address."]
#[doc(hidden)]
#[inline(always)]
pub fn _ipv6_masks_valid(n: usize, col: u64, bad: u64) -> bool {
    if !(2..=39).contains(&n) {
        return false;
    }
    let mask = (1u64 << n) - 1;
    if (bad & mask) != 0 {
        return false;
    }
    let (c, last) = (col & mask, 1u64 << (n - 1));
    let dc = c & (c >> 1);
    let h = (!c) & mask;
    let h1 = h & (h >> 1);
    let bad_bits = (dc & (dc >> 1)) | (dc & dc.wrapping_sub(1)) | (c & !(c >> 1) & 1) | (c & !(c << 1) & last) | (h1 & (h1 >> 2) & (h >> 4));
    if bad_bits != 0 {
        return false;
    }
    let g = (h & !(h << 1)).count_ones();
    if dc != 0 {
        g < 8
    } else {
        g == 8
    }
}
#[cold]
#[inline(never)]
fn scan_ipv6_masks<const FIND_RB: bool>(v: &[u8], s_off: usize, max_len: usize) -> (u64, u64, u64) {
    let (end, mut off, mut shift, mut rb, mut col, mut bad) = (v.len().min(s_off + max_len), s_off, 0u32, 0u64, 0u64, 0u64);
    while off + 16 <= end {
        let ch = chunk16(v, off);
        let r = if FIND_RB { byte_mask_16(ch, b']') } else { 0 };
        rb |= (r as u64) << shift;
        col |= (byte_mask_16(ch, b':') as u64) << shift;
        bad |= (nonzero_mask_16(bad_ipv6_char(ch)) as u64) << shift;
        off += 16;
        shift += 16;
        if FIND_RB && r != 0 {
            return (rb, col, bad);
        }
    }
    for (i, &b) in v[off..end].iter().enumerate() {
        let bit = 1u64 << (shift as usize + i);
        if FIND_RB && b == b']' {
            rb |= bit;
            break;
        } else if b == b':' {
            col |= bit;
        } else if HEX_LUT_STATIC[b as usize] == 0xFF {
            bad |= bit;
        }
    }
    (rb, col, bad)
}
#[inline(never)]
fn scan_ipv6_short(v: &[u8], s_off: usize) -> Option<usize> {
    if s_off + 8 <= v.len() {
        let w = read_le_u64(v, s_off);
        let bm = swar_bad_ipv6_8(w);
        if bm != 0 {
            let n = (bm.trailing_zeros() >> 3) as usize;
            let col0 = movemask8(_swar::word_has_mask(w, b':'));
            return (n >= 2 && v[s_off + n] == b']' && _ipv6_masks_valid(n, col0, 0)).then_some(s_off + n);
        }
    }
    let (rb, col, bad) = scan_ipv6_masks::<true>(v, s_off, 48);
    if rb == 0 {
        return None;
    }
    let n = rb.trailing_zeros() as usize;
    _ipv6_masks_valid(n, col, bad).then_some(s_off + n)
}
#[inline(always)]
fn ipv6_masks_valid_le15(n: usize, col: u32) -> bool {
    let mask = (1u32 << n) - 1;
    let c = col & mask;
    let dc = c & (c >> 1);
    let h = (!c) & mask;
    let h1 = h & (h >> 1);
    let bad_bits = (dc & (dc >> 1)) | (dc & dc.wrapping_sub(1)) | (c & !(c >> 1) & 1) | (c & !(c << 1) & (1u32 << (n - 1))) | (h1 & (h1 >> 2) & (h >> 4));
    bad_bits == 0 && (dc != 0 || (n == 15 && c == 0x2AAA))
}
#[inline(always)]
fn scan_ipv6_fast(v: &[u8], s_off: usize) -> Option<usize> {
    if s_off + 16 <= v.len() {
        let ch = chunk16(v, s_off);
        let col0 = byte_mask_16(ch, b':') as u64;
        let bm = nonzero_mask_16(bad_ipv6_char(ch));
        if bm != 0 {
            let n = bm.trailing_zeros() as usize;
            return (n >= 2 && ch[n] == b']' && ipv6_masks_valid_le15(n, col0 as u32)).then_some(s_off + n);
        }
        let (rb, col_rest, bad) = scan_ipv6_masks::<true>(v, s_off + 16, 32);
        if rb == 0 {
            return None;
        }
        let n = 16 + rb.trailing_zeros() as usize;
        return _ipv6_masks_valid(n, col0 | (col_rest << 16), bad << 16).then_some(s_off + n);
    }
    scan_ipv6_short(v, s_off)
}
#[cold]
#[inline(never)]
fn is_bare_ipv6_slow(s: &[u8]) -> bool {
    let (len, mut i, mut groups, mut seen_dc) = (s.len(), 0usize, 0u8, false);
    if s[0] == b':' {
        if s[1] != b':' {
            return false;
        }
        (seen_dc, i) = (true, 2);
        if i == len {
            return true;
        }
    }
    while i < len {
        let (seg, mut digits) = (i, 0u8);
        while i < len && digits < 4 && HEX_LUT_STATIC[s[i] as usize] != 0xFF {
            (i, digits) = (i + 1, digits + 1);
        }
        if i == len {
            if digits == 0 || groups >= 8 {
                return false;
            }
            groups += 1;
            break;
        }
        match s[i] {
            b':' => {
                if digits == 0 || groups >= 8 || i + 1 >= len {
                    return false;
                }
                (groups, i) = (groups + 1, i + 1);
                if s[i] == b':' {
                    if seen_dc {
                        return false;
                    }
                    (seen_dc, i) = (true, i + 1);
                    if i == len {
                        break;
                    }
                }
            }
            b'.' => {
                if !_fast_canonical_ipv4(&s[seg..]) {
                    return false;
                }
                groups += 2;
                break;
            }
            _ => return false,
        }
    }
    if seen_dc {
        groups < 8
    } else {
        groups == 8
    }
}
/// Validates an unbracketed RFC 3986 IPv6 address literal (including embedded IPv4).
#[inline]
pub(crate) fn is_bare_ipv6(s: &[u8]) -> bool {
    let len = s.len();
    if !(2..=45).contains(&len) {
        return false;
    }
    if len <= 39 {
        let (_, col, bad) = scan_ipv6_masks::<false>(s, 0, len);
        if bad == 0 {
            return _ipv6_masks_valid(len, col, 0);
        } else if !s.contains(&b'.') {
            return false;
        }
    }
    is_bare_ipv6_slow(s)
}
#[cold]
#[inline(never)]
fn parse_ipv6_slow(v: &[u8], start: usize) -> Option<usize> {
    let (s_off, max_end) = (start + 1, v.len().min(start + 47));
    if s_off + 2 >= max_end {
        return None;
    }
    let rel = v[s_off..max_end].iter().position(|&b| b == b']')?;
    is_bare_ipv6(&v[s_off..s_off + rel]).then_some(s_off + rel)
}
#[inline(always)]
fn parse_bracketed_ipv6_end(v: &[u8], start: usize) -> Option<usize> {
    (start + 3 < v.len()).then(|| scan_ipv6_fast(v, start + 1).or_else(|| parse_ipv6_slow(v, start))).flatten()
}
#[cold]
#[inline(never)]
fn parse_ipv6_authority(v: &[u8]) -> Option<(usize, Option<u16>, HostKind)> {
    let after = parse_bracketed_ipv6_end(v, 0)? + 1;
    let port = if after == v.len() {
        None
    } else if v[after] == b':' {
        _parse_port_tail(v, after + 1, false)?.0
    } else {
        return None;
    };
    Some((after, port, HostKind::Ipv6))
}
#[cold]
#[inline(never)]
fn host_fast_long(s: &[u8]) -> bool {
    let (sl, mut i, mut ph, mut ls, mut pe) = (s.len(), 0usize, 0u16, 0usize, 0usize);
    loop {
        let c = chunk16(s, i);
        let dots = byte_mask_16(c, b'.');
        if u128::from_ne_bytes(bad_host(c)) != 0 || ((dots & (dots >> 1)) | (ph & (dots & 1))) != 0 {
            return false;
        }
        let nd = dots & (u16::MAX << (pe - i));
        if nd != 0 {
            if (i + nd.trailing_zeros() as usize) - ls > 63 {
                return false;
            }
            ls = i + 16 - nd.leading_zeros() as usize;
        } else if i + 16 - ls > 63 {
            return false;
        }
        pe = i + 16;
        if pe == sl {
            break;
        }
        (ph, i) = if i + 32 <= sl { (dots >> 15, i + 16) } else { (0, sl - 16) };
    }
    !s[ls].is_ascii_digit()
}
#[inline]
fn host_fast_ok(v: &[u8]) -> bool {
    let s = v.strip_suffix(b".").unwrap_or(v);
    let sl = s.len();
    if sl == 0 || v.len() > 255 || s[0] == b'.' || s[sl - 1] == b'.' {
        return false;
    }
    let ls = if sl < 8 {
        let (mut pd, mut ls) = (false, 0);
        for (i, &b) in s.iter().enumerate() {
            if b == b'.' {
                if pd {
                    return false;
                }
                (pd, ls) = (true, i + 1);
            } else if b.is_ascii_alphanumeric() || b == b'-' {
                pd = false;
            } else {
                return false;
            }
        }
        ls
    } else if sl < 16 {
        let (w0, w1) = (read_le_u64(s, 0), read_le_u64(s, sl - 8));
        if (swar_bad_host8(w0) | swar_bad_host8(w1)) != 0 {
            return false;
        }
        let (d0, d1) = (_swar::word_has_mask(w0, b'.'), _swar::word_has_mask(w1, b'.'));
        if ((d0 & (d0 >> 8)) | (d1 & (d1 >> 8))) != 0 {
            return false;
        }
        if d1 != 0 {
            sl - (d1.leading_zeros() as usize >> 3)
        } else if d0 != 0 {
            8 - (d0.leading_zeros() as usize >> 3)
        } else {
            0
        }
    } else if sl <= 32 {
        let (c0, c1) = (chunk16(s, 0), chunk16(s, sl - 16));
        if crate::is_nonzero16(crate::or16(bad_host(c0), bad_host(c1))) {
            return false;
        }
        let (d0, d1) = (byte_mask_16(c0, b'.'), byte_mask_16(c1, b'.'));
        if ((d0 & (d0 >> 1)) | (d1 & (d1 >> 1)) | if sl == 32 { (d0 >> 15) & (d1 & 1) } else { 0 }) != 0 {
            return false;
        }
        if d1 != 0 {
            sl - d1.leading_zeros() as usize
        } else if d0 != 0 {
            16 - d0.leading_zeros() as usize
        } else {
            0
        }
    } else {
        return host_fast_long(s);
    };
    !s[ls].is_ascii_digit()
}
/// Splits a trailing `:port` (when `value` ends in an ASCII digit), returning `(host, port)`.
#[doc(hidden)]
#[inline]
pub fn _split_digit_end_port(value: &[u8]) -> Option<(&[u8], Option<u16>)> {
    let len = value.len();
    if len >= 6 && value[len - 5] == b':' {
        let d = read_le_u32(value, len - 4).wrapping_sub(0x3030_3030);
        if ((d | d.wrapping_add(0x0606_0606)) & 0xF0F0_F0F0) == 0 {
            let p = ((d & 0xff) * 1000 + ((d >> 8) & 0xff) * 100 + ((d >> 16) & 0xff) * 10 + (d >> 24)) as u16;
            return Some((&value[..len - 5], Some(p)));
        }
    }
    let mut i = len - 1;
    let b = len.saturating_sub(6);
    while i > b {
        i -= 1;
        let c = value[i];
        if c == b':' {
            if i == 0 {
                return None;
            }
            let tail = &value[i + 1..];
            let p = match tail.len() {
                1 => (tail[0] - b'0') as u32,
                2 => (tail[0] - b'0') as u32 * 10 + (tail[1] - b'0') as u32,
                3 => (tail[0] - b'0') as u32 * 100 + (tail[1] - b'0') as u32 * 10 + (tail[2] - b'0') as u32,
                4 => (tail[0] - b'0') as u32 * 1000 + (tail[1] - b'0') as u32 * 100 + (tail[2] - b'0') as u32 * 10 + (tail[3] - b'0') as u32,
                _ => (tail[0] - b'0') as u32 * 10_000 + (tail[1] - b'0') as u32 * 1000 + (tail[2] - b'0') as u32 * 100 + (tail[3] - b'0') as u32 * 10 + (tail[4] - b'0') as u32,
            };
            return (p <= 65_535).then_some((&value[..i], Some(p as u16)));
        }
        if c.wrapping_sub(b'0') > 9 {
            break;
        }
    }
    Some((value, None))
}
#[cold]
#[inline(never)]
fn validate_host_slow(hp_orig: &[u8]) -> Option<HostKind> {
    if hp_orig.is_empty() || hp_orig.len() > 255 {
        return None;
    }
    let has_trailing_dot = hp_orig.len() > 1 && hp_orig.ends_with(b".");
    let hp = if has_trailing_dot { &hp_orig[..hp_orig.len() - 1] } else { hp_orig };
    let (mut vals, mut n, mut num, mut dec, mut lnum) = ([0u64; 4], 0usize, true, true, false);
    for l in hp.split(|&b| b == b'.') {
        if !(1..=63).contains(&l.len()) {
            return None;
        }
        let mut i = 0;
        while i < l.len() {
            let b = l[i];
            i += if b == b'%' && hex2_non_ctl(l, i) {
                3
            } else if is_unres(b) {
                1
            } else {
                return None;
            };
        }
        let hex = l.len() >= 2 && l[0] == b'0' && (l[1] | 0x20) == b'x';
        let (r, d, id) = if hex {
            (16u32, &l[2..], false)
        } else if l.len() > 1 && l[0] == b'0' {
            (8, l, false)
        } else {
            (10, l, true)
        };
        let p = (!d.is_empty()).then(|| d.iter().try_fold(0u64, |a, &b| a.checked_mul(r as u64)?.checked_add((b as char).to_digit(r)? as u64))).flatten();
        lnum = p.is_some() || l.iter().all(u8::is_ascii_digit) || hex;
        if let Some(x) = p {
            if n < 4 {
                vals[n] = x;
            }
            dec &= id;
        } else {
            (num, dec) = (false, false);
        }
        n += 1;
    }
    let aton = num && n <= 4 && vals[..n - 1].iter().all(|&x| x <= 255) && vals[n - 1] < 256u64.pow((5 - n) as u32);
    let ok4 = !has_trailing_dot && n == 4 && num && dec && vals.iter().all(|&x| x <= 255);
    (!(aton && !(n == 4 && dec)) && !(lnum && !ok4)).then_some(if ok4 { HostKind::Ipv4 } else { HostKind::RegName })
}
#[cold]
#[inline(never)]
fn host_valid_slow(v: &[u8]) -> Option<(usize, Option<u16>, HostKind)> {
    if v[0] == b'[' {
        return parse_ipv6_authority(v);
    }
    let (hp_orig, pp) = v.iter().position(|&b| b == b':').map_or((v, None), |c| (&v[..c], Some(&v[c + 1..])));
    let port = match pp {
        Some(p) => parse_port_opt(p)?,
        None => None,
    };
    validate_host_slow(hp_orig).map(|kind| (hp_orig.len(), port, kind))
}
#[inline]
fn split_host_fast(value: &[u8]) -> Result<(&[u8], Option<u16>, bool), bool> {
    let l = value.len();
    if l == 0 || l > 261 {
        return Err(false);
    } else if value[0] == b'[' {
        return Err(true);
    }
    if value[l - 1].is_ascii_digit() {
        let Some((h, p)) = _split_digit_end_port(value) else { return Err(false) };
        if h.len() > 255 {
            return Err(false);
        }
        return Ok((h, p, h[h.len() - 1].is_ascii_digit() && _fast_canonical_ipv4(h)));
    }
    if l > 255 && !(l == 256 && value[255] == b':') {
        return Err(false);
    }
    Ok((value, None, false))
}
#[inline]
fn parse_host_parts(value: &[u8]) -> Option<(usize, Option<u16>, HostKind)> {
    match split_host_fast(value) {
        Ok((h, p, true)) => Some((h.len(), p, HostKind::Ipv4)),
        Ok((h, p, false)) if host_fast_ok(h) => Some((h.len(), p, HostKind::RegName)),
        Ok(_) => host_valid_slow(value),
        Err(true) => parse_ipv6_authority(value),
        Err(false) => None,
    }
}
#[inline(always)]
fn ipv4_and_port_fast(v: &[u8]) -> bool {
    (7..=21).contains(&v.len()) && scan_ipv4_end(v, 0).is_some_and(|i| i == v.len() || (v[i] == b':' && parse_port_u16(&v[i + 1..]).is_some()))
}
#[inline(never)]
pub(crate) fn host_valid_impl(value: &[u8]) -> bool {
    let l = value.len();
    if l == 0 || l > 261 {
        return false;
    }
    if value[0].is_ascii_digit() && value[l - 1].is_ascii_digit() && ipv4_and_port_fast(value) {
        return true;
    }
    parse_host_parts(value).is_some()
}
#[inline(always)]
fn pchar_step(pq: &[u8], i: usize, br: bool) -> usize {
    match CHAR_FLAGS[pq[i] as usize] & CF_PCHAR_MASK {
        1 => 1,
        2 if br => 1,
        3 if hex2_ok(pq, i) => 3,
        _ => 0,
    }
}
#[cold]
#[inline(never)]
fn pchar_scalar_scan<const FIND_Q: bool>(pq: &[u8], br: bool, mut q: Option<usize>, base: usize) -> Option<Option<usize>> {
    let mut i = 0;
    while i < pq.len() {
        let s = pchar_step(pq, i, br);
        if s == 0 {
            return None;
        } else if FIND_Q && q.is_none() && pq[i] == b'?' {
            q = Some(base + i);
        }
        i += s;
    }
    Some(q)
}
#[cold]
#[inline(never)]
fn pchar_hybrid_scan<const FIND_Q: bool>(pq: &[u8], mut i: usize, br: bool, mut q: Option<usize>) -> Option<Option<usize>> {
    while pq.len() - i >= 16 {
        let c = chunk16(pq, i);
        let bm = nonzero_mask_16(bad_pchar(c));
        if bm == 0 {
            if FIND_Q && q.is_none() {
                let qm = byte_mask_16(c, b'?');
                if qm != 0 {
                    q = Some(i + qm.trailing_zeros() as usize);
                }
            }
            i += 16;
            continue;
        }
        let adv = bm.trailing_zeros() as usize;
        if FIND_Q && q.is_none() && adv > 0 {
            let qm = byte_mask_16(c, b'?') & ((1u16 << adv) - 1);
            if qm != 0 {
                q = Some(i + qm.trailing_zeros() as usize);
            }
        }
        i += adv;
        let s = pchar_step(pq, i, br);
        if s == 0 {
            return None;
        } else if FIND_Q && q.is_none() && pq[i] == b'?' {
            q = Some(i);
        }
        i += s;
    }
    if i >= pq.len() {
        Some(q)
    } else {
        pchar_scalar_scan::<FIND_Q>(&pq[i..], br, q, i)
    }
}
#[inline(never)]
fn pchar_long_scan(pq: &[u8], br: bool) -> Option<Option<usize>> {
    let (len, (chunks, rem), mut i, mut q) = (pq.len(), pq.as_chunks::<16>(), 0usize, None);
    for c in chunks {
        if u128::from_ne_bytes(bad_pchar(c)) != 0 {
            return pchar_hybrid_scan::<true>(pq, i, br, q);
        } else if q.is_none() {
            let qm = byte_mask_16(c, b'?');
            if qm != 0 {
                q = Some(i + qm.trailing_zeros() as usize);
            }
        }
        i += 16;
    }
    if !rem.is_empty() {
        let (tail, c) = (len - 16, chunk16(pq, len - 16));
        if u128::from_ne_bytes(bad_pchar(c)) != 0 {
            return pchar_hybrid_scan::<true>(pq, i, br, q);
        } else if q.is_none() {
            let qm = byte_mask_16(c, b'?') >> (i - tail);
            if qm != 0 {
                q = Some(i + qm.trailing_zeros() as usize);
            }
        }
    }
    Some(q)
}
#[inline(always)]
fn pchar_fast_no_query(buf: &[u8], off: usize, len: usize) -> bool {
    if len <= 8 {
        if buf.len() - off >= 8 {
            let mask = u64::MAX >> (64 - 8 * len);
            return (swar_bad_path_fast8(read_le_u64(buf, off) & mask) & mask) == 0;
        }
        if len >= 4 {
            return (swar_bad_path_fast4(read_le_u32(buf, off)) | swar_bad_path_fast4(read_le_u32(buf, off + len - 4))) == 0;
        }
    } else if len <= 16 {
        return (swar_bad_path_fast8(read_le_u64(buf, off)) | swar_bad_path_fast8(read_le_u64(buf, off + len - 8))) == 0;
    }
    false
}
#[inline(always)]
fn pchar_in_buf(buf: &[u8], off: usize, len: usize, br: bool) -> bool {
    let s = &buf[off..off + len];
    if len >= 16 {
        return scan_all_16(s, bad_pchar) || pchar_hybrid_scan::<false>(s, 0, br, None).is_some();
    }
    len == 0 || pchar_fast_no_query(buf, off, len) || (len < 4 && s.iter().all(|&b| (CHAR_FLAGS[b as usize] & CF_PCHAR_MASK) == 1)) || pchar_scalar_scan::<false>(s, br, None, 0).is_some()
}
#[inline]
pub(crate) fn pchar_valid(pq: &[u8], br: bool) -> bool {
    pchar_in_buf(pq, 0, pq.len(), br)
}
#[inline(always)]
pub(crate) fn scheme_valid(s: &[u8]) -> bool {
    s == b"https" || s == b"http" || (s.first().is_some_and(u8::is_ascii_alphabetic) && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
}
#[inline(always)]
fn find_port_colon(h: &[u8]) -> Option<usize> {
    if h.first() == Some(&b'[') {
        h.iter().position(|&b| b == b']').and_then(|c| (h.get(c + 1) == Some(&b':')).then_some(c + 1))
    } else {
        h.iter().position(|&b| b == b':')
    }
}
#[inline]
pub(crate) fn has_non_empty_port(auth: &[u8]) -> bool {
    find_port_colon(auth).is_some_and(|c| c + 1 < auth.len())
}
fn split_auth_port(h: &[u8]) -> (&[u8], Option<u16>) {
    match find_port_colon(h) {
        Some(c) if c > 0 => (&h[..c], parse_port_opt(&h[c + 1..]).flatten()),
        _ => (h, None),
    }
}
fn authority_matches(ha: &[u8], pa: Option<u16>, b: &[u8], sch: &[u8]) -> bool {
    let def = if sch.eq_ignore_ascii_case(b"http") {
        Some(80)
    } else if sch.eq_ignore_ascii_case(b"https") {
        Some(443)
    } else {
        None
    };
    let (hb, pb) = split_auth_port(b);
    ha.eq_ignore_ascii_case(hb) && pa.filter(|&p| Some(p) != def) == pb.filter(|&p| Some(p) != def)
}
/// Constructs a [`PathAndQuery`] from a base offset, total length, and optional `?` index.
#[doc(hidden)]
#[inline(always)]
pub fn _make_pq(base_off: u32, len: usize, q: Option<usize>) -> PathAndQuery {
    match q {
        Some(q) => PathAndQuery { path: Span { off: base_off, len: q as u32 }, query: Some(Span { off: base_off + q as u32 + 1, len: (len - q - 1) as u32 }) },
        None => PathAndQuery { path: Span { off: base_off, len: len as u32 }, query: None },
    }
}
#[inline(always)]
fn pick_q(q0: u64, q1: impl FnOnce() -> u64, off1: usize, shift: u32) -> Option<usize> {
    if q0 != 0 {
        Some((q0.trailing_zeros() >> shift) as usize)
    } else {
        let m = q1();
        (m != 0).then(|| off1 + ((m.trailing_zeros() >> shift) as usize))
    }
}
#[inline(always)]
fn scan_pq_fast(s: &[u8], base_off: u32) -> Option<PathAndQuery> {
    let len = s.len();
    let q = if len >= 16 {
        if len <= 32 {
            let (Some(c0), Some(c1)) = (s.first_chunk::<16>(), s.last_chunk::<16>()) else {
                return None;
            };
            #[cfg(target_feature = "avx2")]
            {
                let mut both = [0u8; 32];
                both[..16].copy_from_slice(c0);
                both[16..].copy_from_slice(c1);
                if is_nonzero32(bad_pchar32(&both)) {
                    return None;
                }
                let qm = byte_mask_32(&both, b'?');
                let q0 = qm as u16;
                if q0 != 0 {
                    Some(q0.trailing_zeros() as usize)
                } else if qm != 0 {
                    Some(len - 16 + (qm >> 16).trailing_zeros() as usize)
                } else {
                    None
                }
            }
            #[cfg(not(target_feature = "avx2"))]
            {
                if crate::is_nonzero16(crate::or16(bad_pchar(c0), bad_pchar(c1))) {
                    return None;
                }
                let q0 = byte_mask_16(c0, b'?');
                if q0 != 0 {
                    Some(q0.trailing_zeros() as usize)
                } else {
                    let q1 = byte_mask_16(c1, b'?');
                    (q1 != 0).then(|| len - 16 + q1.trailing_zeros() as usize)
                }
            }
        } else if len <= 64 {
            #[cfg(target_feature = "avx2")]
            {
                let (Some(c0), Some(c1)) = (s.first_chunk::<32>(), s.last_chunk::<32>()) else {
                    return None;
                };
                let (mut b0, b1) = (bad_pchar32(c0), bad_pchar32(c1));
                for i in 0..32 {
                    b0[i] |= b1[i];
                }
                if is_nonzero32(b0) {
                    return None;
                }
                let q01 = byte_mask_32(c0, b'?');
                if q01 != 0 {
                    Some(q01.trailing_zeros() as usize)
                } else {
                    let q23 = byte_mask_32(c1, b'?');
                    (q23 != 0).then(|| len - 32 + q23.trailing_zeros() as usize)
                }
            }
            #[cfg(not(target_feature = "avx2"))]
            {
                let (c0, c1, c2, c3) = (chunk16(s, 0), chunk16(s, 16), chunk16(s, len - 32), chunk16(s, len - 16));
                if crate::is_nonzero16(crate::or16(crate::or16(bad_pchar(c0), bad_pchar(c1)), crate::or16(bad_pchar(c2), bad_pchar(c3)))) {
                    return None;
                }
                let q01 = (byte_mask_16(c0, b'?') as u32) | ((byte_mask_16(c1, b'?') as u32) << 16);
                if q01 != 0 {
                    Some(q01.trailing_zeros() as usize)
                } else {
                    let q23 = (byte_mask_16(c2, b'?') as u32) | ((byte_mask_16(c3, b'?') as u32) << 16);
                    (q23 != 0).then(|| len - 32 + q23.trailing_zeros() as usize)
                }
            }
        } else {
            return None;
        }
    } else if len >= 8 {
        let (w0, w1) = (read_le_u64(s, 0), read_le_u64(s, len - 8));
        if (_swar_bad_pchar8(w0) | _swar_bad_pchar8(w1)) != 0 {
            return None;
        }
        pick_q(_swar::word_has_mask(w0, b'?'), || _swar::word_has_mask(w1, b'?'), len - 8, 3)
    } else if len >= 4 {
        let (w0, w1) = (read_le_u32(s, 0), read_le_u32(s, len - 4));
        if (swar_bad_pchar4(w0) | swar_bad_pchar4(w1)) != 0 {
            return None;
        }
        pick_q(_swar::word_has_mask4(w0, b'?') as u64, || _swar::word_has_mask4(w1, b'?') as u64, len - 4, 3)
    } else {
        return None;
    };
    Some(_make_pq(base_off, len, q))
}
#[cold]
#[inline(never)]
fn parse_pq_slow(buf: &[u8], off: usize, len: usize, base_off: u32, br: bool) -> Result<PathAndQuery, SecureError> {
    let q = if len >= 16 { pchar_long_scan(&buf[off..off + len], br) } else { pchar_scalar_scan::<true>(&buf[off..off + len], br, None, 0) }.ok_or(SecureError::MalformedRequestTarget)?;
    Ok(_make_pq(base_off, len, q))
}
#[inline]
fn parse_pq_inner(buf: &[u8], off: usize, len: usize, base_off: u32, br: bool) -> Result<PathAndQuery, SecureError> {
    if let Some(pq) = scan_pq_fast(&buf[off..off + len], base_off) {
        return Ok(pq);
    }
    parse_pq_slow(buf, off, len, base_off, br)
}
#[inline(always)]
fn bad_path32(c: &[u8; 32]) -> [u8; 32] {
    let mut r = [0u8; 32];
    for i in 0..32 {
        let b = c[i];
        r[i] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'-').saturating_sub(12));
    }
    r
}
#[inline(always)]
fn bad_path32_nz(c: &[u8; 32]) -> bool {
    let r = bad_path32(c);
    crate::is_nonzero16(crate::or16(*chunk16(&r, 0), *chunk16(&r, 16)))
}
#[cold]
#[inline(never)]
fn scan_pchar_16_cold(s: &[u8]) -> bool {
    scan_all_16(s, bad_pchar)
}
#[cold]
#[inline(never)]
fn origin_target_long(s: &[u8]) -> bool {
    let ((chunks, rem), mut off) = (s.as_chunks::<32>(), 0usize);
    for c in chunks {
        if bad_path32_nz(c) {
            return scan_pchar_16_cold(&s[off..]);
        }
        off += 32;
    }
    !(!rem.is_empty() && s.last_chunk::<32>().is_some_and(bad_path32_nz) && !scan_pchar_16_cold(&s[s.len() - 32..]))
}
#[doc(hidden)]
#[inline(always)]
pub fn _origin_target_fast(buf: &[u8], off: usize, len: usize) -> bool {
    len > 0 && off + len <= buf.len() && buf[off] == b'/' && origin_target_fast(buf, off, len)
}
#[inline(always)]
pub(crate) fn origin_target_fast(buf: &[u8], off: usize, len: usize) -> bool {
    if len == 1 {
        return true;
    } else if buf[off + 1] == b'/' {
        return false;
    }
    let s = &buf[off..off + len];
    if len >= 32 {
        if len <= 64
            && let (Some(f32), Some(l32)) = (s.first_chunk::<32>(), s.last_chunk::<32>())
        {
            let mut acc = bad_path32(f32);
            let r2 = bad_path32(l32);
            for i in 0..32 {
                acc[i] |= r2[i];
            }
            return !crate::is_nonzero16(crate::or16(*chunk16(&acc, 0), *chunk16(&acc, 16))) || scan_pchar_16_cold(s);
        }
        return origin_target_long(s);
    }
    if len >= 16 {
        !crate::is_nonzero16(crate::or16(bad_pchar(chunk16(s, 0)), bad_pchar(chunk16(s, len - 16))))
    } else {
        pchar_fast_no_query(buf, off, len)
    }
}
#[cold]
#[inline(never)]
pub(crate) fn origin_target_fallback(buf: &[u8], off: usize, len: usize, br: bool) -> bool {
    origin_target_valid(buf, off, len, br)
}
#[inline(always)]
pub(crate) fn origin_target_valid(buf: &[u8], off: usize, len: usize, br: bool) -> bool {
    len == 1 || (buf[off + 1] != b'/' && pchar_in_buf(buf, off, len, br))
}
#[inline(always)]
fn find_auth_end_swar(s: &[u8]) -> usize {
    let mut i = 0usize;
    while i + 8 <= s.len() {
        let w = read_le_u64(s, i);
        let m = _swar::word_has_mask(w, b'/') | _swar::word_has_mask(w, b'?');
        if m != 0 {
            return i + (m.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < s.len() {
        if s[i] == b'/' || s[i] == b'?' {
            return i;
        }
        i += 1;
    }
    s.len()
}
#[inline(always)]
fn check_dots_mask(mut dm: u16, off: usize, mut last_ls: usize) -> Option<usize> {
    while dm != 0 {
        let dp = off + dm.trailing_zeros() as usize;
        if dp - last_ls > 63 {
            return None;
        }
        last_ls = dp + 1;
        dm &= dm - 1;
    }
    Some(last_ls)
}
#[inline(never)]
fn scan_regname_long_from(rest: &[u8], mut i: usize, mut prev_dot: bool, mut last_ls: usize) -> Option<usize> {
    let max_end = rest.len().min(255);
    while i + 16 <= max_end {
        let c = chunk16(rest, i);
        let (dm, bh) = (byte_mask_16(c, b'.'), nonzero_mask_16(bad_host(c)));
        if bh == 0 {
            if (prev_dot && (dm & 1) != 0) || (dm & (dm >> 1)) != 0 {
                return None;
            }
            if dm != 0 {
                last_ls = check_dots_mask(dm, i, last_ls)?;
            } else if i + 16 - last_ls > 63 {
                return None;
            }
            prev_dot = (dm >> 15) != 0;
            i += 16;
            continue;
        }
        let h = bh.trailing_zeros() as usize;
        let d = dm & ((1u16 << h) - 1);
        if (prev_dot && (h == 0 || (d & 1) != 0)) || (d & (d >> 1)) != 0 || (h > 0 && ((d >> (h - 1)) & 1) != 0) {
            return None;
        }
        last_ls = if i == 0 {
            if d != 0 {
                16 - d.leading_zeros() as usize
            } else {
                0
            }
        } else {
            check_dots_mask(d, i, last_ls)?
        };
        let hlen = i + h;
        return (hlen > 0 && hlen - last_ls <= 63 && !rest[last_ls].is_ascii_digit()).then_some(hlen);
    }
    while i < max_end {
        let b = rest[i];
        if b == b'.' {
            if prev_dot || i - last_ls > 63 {
                return None;
            }
            (prev_dot, last_ls) = (true, i + 1);
        } else if b.is_ascii_alphanumeric() || b == b'-' {
            prev_dot = false;
        } else {
            break;
        }
        i += 1;
    }
    if i == 255 && rest.len() > 255 && (rest[255].is_ascii_alphanumeric() || matches!(rest[255], b'-' | b'.')) {
        return None;
    }
    (i > 0 && !prev_dot && i - last_ls <= 63 && !rest[last_ls].is_ascii_digit()).then_some(i)
}
#[inline(never)]
fn scan_regname_short(rest: &[u8]) -> Option<usize> {
    if rest.is_empty() || rest[0] == b'.' {
        return None;
    }
    if rest.len() >= 8 {
        let w = read_le_u64(rest, 0);
        let bm = swar_bad_host8(w);
        if bm != 0 {
            let h = (bm.trailing_zeros() >> 3) as usize;
            if h == 0 {
                return None;
            }
            let d = (movemask8(_swar::word_has_mask(w, b'.')) as u16) & ((1u16 << h) - 1);
            if (d & (d >> 1)) != 0 || ((d >> (h - 1)) & 1) != 0 {
                return None;
            }
            let last_ls = if d != 0 { 16 - d.leading_zeros() as usize } else { 0 };
            return (!rest[last_ls].is_ascii_digit()).then_some(h);
        }
    }
    scan_regname_long_from(rest, 0, false, 0)
}
#[doc = "SIMD/scalar prefix scanner for reg-name hosts starting at `ps[a_start..]`."]
#[doc(hidden)]
#[inline(always)]
pub fn _scan_regname_prefix_swar(ps: &[u8], a_start: usize) -> Option<usize> {
    let rest = &ps[a_start..];
    if rest.is_empty() || rest[0] == b'.' {
        return None;
    }
    if rest.len() >= 16 {
        let c = chunk16(rest, 0);
        let bm = nonzero_mask_16(bad_host(c));
        let dm = (movemask8(_swar::word_has_mask(read_le_u64(rest, 0), b'.')) | (movemask8(_swar::word_has_mask(read_le_u64(rest, 8), b'.')) << 8)) as u16;
        if bm != 0 {
            let h = bm.trailing_zeros() as usize;
            if h == 0 {
                return None;
            }
            let d = dm & ((1u16 << h) - 1);
            if (d & (d >> 1)) != 0 || ((d >> (h - 1)) & 1) != 0 {
                return None;
            }
            let last_ls = if d != 0 { 16 - d.leading_zeros() as usize } else { 0 };
            return (!c[last_ls].is_ascii_digit()).then_some(h);
        }
        if (dm & (dm >> 1)) != 0 {
            return None;
        }
        let last_ls = if dm != 0 { 16 - dm.leading_zeros() as usize } else { 0 };
        return scan_regname_long_from(rest, 16, (dm >> 15) != 0, last_ls);
    }
    scan_regname_short(rest)
}
#[inline(always)]
pub(crate) fn fast_http_scheme_len(ps: &[u8]) -> Option<usize> {
    if ps.len() >= 8 {
        let w = read_le_u64(ps, 0);
        if (w | 0x0000_0020_2020_2020) == u64::from_le_bytes(*b"https://") {
            Some(5)
        } else if ((w & 0x00FF_FFFF_FFFF_FFFF) | 0x0000_0000_2020_2020) == u64::from_le_bytes(*b"http://\0") {
            Some(4)
        } else {
            None
        }
    } else {
        None
    }
}
#[inline(never)]
fn parse_ipv4_prefix_fast(ps: &[u8], a_start: usize) -> Option<usize> {
    scan_ipv4_end(ps, a_start).filter(|&i| i == ps.len() || matches!(ps[i], b':' | b'/' | b'?')).map(|i| i - a_start)
}
#[inline(always)]
fn parse_abs_host_fast(ps: &[u8], a_start: usize) -> Option<(usize, Option<u16>, HostKind, usize)> {
    let len = ps.len();
    if a_start >= len {
        return None;
    }
    let (host_len, kind) = if ps[a_start] == b'[' {
        (parse_bracketed_ipv6_end(ps, a_start)? - a_start + 1, HostKind::Ipv6)
    } else {
        match _scan_regname_prefix_swar(ps, a_start) {
            Some(h) => (h, HostKind::RegName),
            None => (parse_ipv4_prefix_fast(ps, a_start)?, HostKind::Ipv4),
        }
    };
    let end = a_start + host_len;
    let (port, a_end) = match ps.get(end) {
        None | Some(b'/' | b'?') => (None, end),
        Some(b':') => _parse_port_tail(ps, end + 1, true)?,
        _ => return None,
    };
    Some((host_len, port, kind, a_end))
}
#[doc = "Internal fast path for parsing `http://` or `https://` scheme and authority prefix of an absolute-form target."]
#[doc(hidden)]
#[inline(always)]
pub fn _parse_abs_prefix_fast(ps: &[u8]) -> Option<(usize, usize, Option<u16>, HostKind, usize)> {
    let ss = fast_http_scheme_len(ps)?;
    let (host_len, port, kind, p) = parse_abs_host_fast(ps, ss + 3)?;
    Some((ss, host_len, port, kind, p))
}
#[doc = "Internal fast path for non-origin HTTP request targets (absolute-form, authority-form, asterisk-form)."]
#[doc(hidden)]
#[inline]
pub fn _parse_target_non_origin(ps: &[u8], base_off: u32, br: bool) -> Result<ParsedTarget, SecureError> {
    let len = ps.len();
    if let Some(ss) = fast_http_scheme_len(ps) {
        let a_start = ss + 3;
        if let Some((host_len, port, kind, p)) = parse_abs_host_fast(ps, a_start) {
            let pq = if p == len {
                None
            } else {
                Some(match scan_pq_fast(&ps[p..], base_off + p as u32) {
                    Some(pq) => pq,
                    None => parse_pq_slow(ps, p, len - p, base_off + p as u32, br)?,
                })
            };
            return Ok(ParsedTarget {
                form: TargetForm::Absolute,
                scheme: Some(Span { off: base_off, len: ss as u32 }),
                authority: Some(Authority { host: Span { off: base_off + a_start as u32, len: host_len as u32 }, port, kind }),
                path_and_query: pq,
            });
        }
        return parse_abs_after_scheme(ps, ss, base_off, br);
    }
    parse_target_other(ps, base_off, br)
}
#[inline(always)]
fn parse_target_fast_entry(_buf: &[u8], span: Span, ps: &[u8], br: bool) -> Result<ParsedTarget, SecureError> {
    let len = ps.len();
    if len == 0 {
        return Err(SecureError::MalformedRequestTarget);
    }
    if ps[0] == b'/' {
        if len == 1 {
            return Ok(ParsedTarget { form: TargetForm::Origin, scheme: None, authority: None, path_and_query: Some(PathAndQuery { path: Span { off: span.off, len: 1 }, query: None }) });
        }
        bail_if!(ps[1] == b'/', SecureError::MalformedRequestTarget);
        let pq = match scan_pq_fast(ps, span.off) {
            Some(pq) => pq,
            None => parse_pq_slow(ps, 0, len, span.off, br)?,
        };
        return Ok(ParsedTarget { form: TargetForm::Origin, scheme: None, authority: None, path_and_query: Some(pq) });
    }
    _parse_target_non_origin(ps, span.off, br)
}
#[cold]
#[inline(never)]
fn parse_abs_host_fallback(ps: &[u8], a_start: usize) -> Result<(usize, Option<u16>, HostKind, usize), SecureError> {
    let end = a_start + find_auth_end_swar(&ps[a_start..]);
    let (hl, p, k) = parse_host_parts(&ps[a_start..end]).ok_or(SecureError::MalformedRequestTarget)?;
    Ok((hl, p, k, end))
}
#[cold]
#[inline(never)]
fn parse_abs_after_scheme(ps: &[u8], ss: usize, base_off: u32, br: bool) -> Result<ParsedTarget, SecureError> {
    let a_start = ss + 3;
    let (host_len, port, kind, a_end) = parse_abs_host_fallback(ps, a_start)?;
    let pq = (a_end < ps.len()).then(|| parse_pq_inner(ps, a_end, ps.len() - a_end, base_off + a_end as u32, br)).transpose()?;
    Ok(ParsedTarget {
        form: TargetForm::Absolute,
        scheme: Some(Span { off: base_off, len: ss as u32 }),
        authority: Some(Authority { host: Span { off: base_off + a_start as u32, len: host_len as u32 }, port, kind }),
        path_and_query: pq,
    })
}
#[cold]
#[inline(never)]
fn parse_authority_split(ps: &[u8], col: usize, base_off: u32) -> Result<ParsedTarget, SecureError> {
    let (hp, pp, bad) = (&ps[..col], &ps[col + 1..], SecureError::MalformedRequestTarget);
    let port = parse_port_opt(pp).flatten().ok_or(bad)?;
    let kind = if hp.is_empty() || hp.len() > 255 {
        return Err(bad);
    } else if hp[hp.len() - 1].is_ascii_digit() && _fast_canonical_ipv4(hp) {
        HostKind::Ipv4
    } else if host_fast_ok(hp) {
        HostKind::RegName
    } else {
        validate_host_slow(hp).ok_or(bad)?
    };
    Ok(ParsedTarget { form: TargetForm::Authority, scheme: None, authority: Some(Authority { host: Span { off: base_off, len: col as u32 }, port: Some(port), kind }), path_and_query: None })
}
#[cold]
#[inline(never)]
fn parse_target_other(ps: &[u8], base_off: u32, br: bool) -> Result<ParsedTarget, SecureError> {
    let bad = SecureError::MalformedRequestTarget;
    if ps == b"*" {
        return Ok(ParsedTarget { form: TargetForm::Asterisk, scheme: None, authority: None, path_and_query: None });
    }
    if ps[0] == b'[' {
        let (host_len, port, kind) = parse_ipv6_authority(ps).ok_or(bad)?;
        ensure!(port.is_some(), bad);
        return Ok(ParsedTarget { form: TargetForm::Authority, scheme: None, authority: Some(Authority { host: Span { off: base_off, len: host_len as u32 }, port, kind }), path_and_query: None });
    }
    let col = ps.iter().position(|&b| b == b':').ok_or(bad)?;
    if ps.get(col..col + 3) != Some(b"://") {
        return parse_authority_split(ps, col, base_off);
    }
    ensure!(scheme_valid(&ps[..col]), bad);
    parse_abs_after_scheme(ps, col, base_off, br)
}
#[inline(always)]
fn parse_target_non_origin(ps: &[u8], base_off: u32, br: bool) -> Result<ParsedTarget, SecureError> {
    _parse_target_non_origin(ps, base_off, br)
}
#[inline(always)]
pub(crate) fn validate_target(buf: &[u8], m: &[u8], p: Span, hs: Option<Span>, max_t: usize, br: bool) -> Result<(), SecureError> {
    let ps = span_bytes(buf, p)?;
    ensure!(!ps.is_empty(), SecureError::MalformedRequestTarget);
    ensure!(ps.len() <= max_t, SecureError::TargetTooLarge);
    if ps[0] != b'/' {
        return validate_target_non_origin(buf, m, ps, hs, br);
    }
    ensure!(m != b"CONNECT" && origin_target_valid(buf, p.off as usize, ps.len(), br), SecureError::MalformedRequestTarget);
    Ok(())
}
#[cold]
#[inline(never)]
pub(crate) fn validate_target_non_origin(buf: &[u8], m: &[u8], ps: &[u8], hs: Option<Span>, br: bool) -> Result<(), SecureError> {
    let bad = SecureError::MalformedRequestTarget;
    let parsed = parse_target_non_origin(ps, 0, br)?;
    match parsed.form {
        TargetForm::Asterisk => ensure!(m == b"OPTIONS", bad),
        TargetForm::Absolute => {
            ensure!(m != b"CONNECT", bad);
            if let Some(h) = hs {
                let auth = parsed.authority.ok_or(bad)?;
                ensure!(authority_matches(auth.host_slice(ps), auth.port, span_bytes(buf, h)?, parsed.scheme.map_or(b"".as_slice(), |s| s.as_slice(ps))), SecureError::HostAuthorityMismatch);
            }
        }
        TargetForm::Authority => {
            ensure!(m == b"CONNECT", bad);
            if let Some(h) = hs {
                ensure!(ps.eq_ignore_ascii_case(span_bytes(buf, h)?), SecureError::HostAuthorityMismatch);
            }
        }
        TargetForm::Origin => {}
    }
    Ok(())
}
doc_enum! { /// RFC 9112 §3.2 HTTP/1.1 request-target syntax form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum TargetForm { Origin => "Origin-form request-target (e.g. `/path?query`)."; Absolute => "Absolute-form request-target (e.g. `http://example.com:8080/path?query`)."; Authority => "Authority-form request-target for `CONNECT` (e.g. `example.com:443`)."; Asterisk => "Asterisk-form request-target for `OPTIONS` (`*`)."; } }
doc_enum! { /// Classification of an RFC 3986 authority host component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum HostKind { Ipv6 => "Bracketed IPv6 literal (e.g. `[::1]`)."; Ipv4 => "Canonical dotted-quad IPv4 address (e.g. `127.0.0.1`)."; RegName => "Registered domain name or percent-encoded reg-name (e.g. `example.com`)."; } }
doc_struct! { /// Zero-copy parsed RFC 3986 authority (`host[:port]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct Authority { host: Span => "Span of the host component (includes `[` and `]` for [`HostKind::Ipv6`])."; port: Option<u16> => "Optional parsed 16-bit TCP port (`None` when absent or empty `host:`)."; kind: HostKind => "Syntax classification of `host`."; } }
doc_struct! { /// Zero-copy split of a validated path and optional query string (excluding `?`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct PathAndQuery { path: Span => "Span of the path component before `?` (or the entire slice when no `?` is present)."; query: Option<Span> => "Span of the query component after `?`, if `?` was present."; } }
doc_struct! { /// Zero-copy parsed RFC 9112 §3.2 HTTP/1.1 request-target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct ParsedTarget { form: TargetForm => "Classified RFC 9112 request-target form."; scheme: Option<Span> => "Scheme span for [`TargetForm::Absolute`] (e.g. `http` or `https`)."; authority: Option<Authority> => "Authority component for [`TargetForm::Absolute`] and [`TargetForm::Authority`]."; path_and_query: Option<PathAndQuery> => "Path and optional query component for [`TargetForm::Origin`] and [`TargetForm::Absolute`]."; } }
doc_enum! { /// Error returned by [`percent_decode`] and [`normalize_path`] family functions.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum UriNormalizeError { InvalidPercentEncoding => "A `%` byte was not followed by two valid ASCII hexadecimal digits."; EmbeddedNul => "A literal `0x00` byte or percent-encoded `%00` sequence was encountered."; PathTraversal => "A `..` dot-segment attempted to traverse above the path root."; PathTooDeep => "The path exceeded the maximum supported segment nesting depth (`256`)."; BufferTooSmall => "The destination [`ByteSink`] or output slice lacked sufficient capacity."; } }
/// Zero-copy result of [`percent_decode`] and [`normalize_path`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded<'a> {
    #[doc = "Fast path: input required no decoding or normalization; the destination sink was untouched."]
    Borrowed(&'a [u8]),
    #[doc = "Slow path: the decoded or normalized bytes (`usize` bytes) were appended to the destination sink."]
    Written(usize),
}
impl Authority {
    crate::pub_getters!( #[inline] host_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] => self.host.as_slice(buf), "Returns the host byte slice from `buf` (includes brackets for IPv6 literals).";
        #[inline] host_unbracketed<'a>(&self, buf: &'a [u8]) -> &'a [u8] => { let s = self.host.as_slice(buf); if matches!(self.kind, HostKind::Ipv6) && s.len() >= 2 { &s[1..s.len() - 1] } else { s } }, "Returns the host byte slice with surrounding `[` and `]` stripped for [`HostKind::Ipv6`].";
        #[inline] const port(&self) -> Option<u16> => self.port, "Returns the parsed 16-bit port number, if present."; #[inline] const kind(&self) -> HostKind => self.kind, "Returns the [`HostKind`] classification of this authority."; );
}
impl PathAndQuery {
    crate::pub_getters!( #[inline] path_slice<'a>(&self, buf: &'a [u8]) -> &'a [u8] => self.path.as_slice(buf), "Returns the path byte slice from `buf`.";
        #[inline] query_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> => self.query.map(|q| q.as_slice(buf)), "Returns the raw query byte slice (without leading `?`) from `buf`, if present.";
        #[inline] query_pairs<'a>(&self, buf: &'a [u8]) -> QueryIter<'a> => QueryIter::new(self.query_slice(buf).unwrap_or(b"")), "Returns a zero-allocation iterator over `(key, value)` byte slice pairs in the query string."; );
}
impl ParsedTarget {
    crate::pub_getters!( #[inline] const form(&self) -> TargetForm => self.form, "Returns the classified [`TargetForm`].";
        #[inline] scheme_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> => self.scheme.map(|s| s.as_slice(buf)), "Returns the scheme byte slice from `buf` for [`TargetForm::Absolute`].";
        #[inline] const authority(&self) -> Option<Authority> => self.authority, "Returns the parsed [`Authority`], if present.";
        #[inline] host_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> => self.authority.map(|a| a.host_slice(buf)), "Returns the host byte slice from `buf`, if an authority is present.";
        #[inline] const port(&self) -> Option<u16> => match self.authority { Some(a) => a.port, None => None }, "Returns the parsed port number, if an authority with a port is present.";
        #[inline] const path_and_query(&self) -> Option<PathAndQuery> => self.path_and_query, "Returns the [`PathAndQuery`] view, if present.";
        #[inline] path_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> => self.path_and_query.map(|pq| pq.path_slice(buf)), "Returns the path byte slice from `buf`, if a path component is present.";
        #[inline] query_slice<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> => self.path_and_query.and_then(|pq| pq.query_slice(buf)), "Returns the raw query byte slice (without leading `?`) from `buf`, if present.";
        #[inline] query_pairs<'a>(&self, buf: &'a [u8]) -> QueryIter<'a> => QueryIter::new(self.query_slice(buf).unwrap_or(b"")), "Returns a zero-allocation iterator over `(key, value)` byte slice pairs in the query string."; );
}
/// Zero-allocation iterator yielding raw `(key, value)` byte slice pairs from an `&`-delimited query string.
///
/// Skips empty segments caused by leading, trailing, or consecutive `&` delimiters.
/// Pairs without `=` yield `(pair, b"")`; pairs starting with `=` yield `(b"", value)`.
#[derive(Clone, Debug)]
pub struct QueryIter<'a> {
    rest: &'a [u8],
}
impl<'a> QueryIter<'a> {
    /// Creates a [`QueryIter`] over a raw query byte slice (without leading `?`).
    #[inline]
    pub const fn new(query: &'a [u8]) -> Self {
        Self { rest: query }
    }
}
impl<'a> Iterator for QueryIter<'a> {
    type Item = (&'a [u8], &'a [u8]);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (s, mut i, len) = (self.rest, 0usize, self.rest.len());
        while i < len && s[i] == b'&' {
            i += 1;
        }
        if i == len {
            self.rest = b"";
            return None;
        }
        let (start, mut eq) = (i, None);
        let split = |end, eq: Option<usize>| match eq {
            Some(e) => (&s[start..e], &s[e + 1..end]),
            None => (&s[start..end], b"".as_slice()),
        };
        while i + 8 <= len {
            let w = read_le_u64(s, i);
            let amp = _swar::word_has_mask(w, b'&');
            if eq.is_none() {
                let eqm = _swar::word_has_mask(w, b'=');
                if eqm != 0 && (amp == 0 || eqm.trailing_zeros() < amp.trailing_zeros()) {
                    eq = Some(i + (eqm.trailing_zeros() >> 3) as usize);
                }
            }
            if amp != 0 {
                let end = i + (amp.trailing_zeros() >> 3) as usize;
                self.rest = &s[end + 1..];
                return Some(split(end, eq));
            }
            i += 8;
        }
        while i < len {
            let b = s[i];
            if b == b'&' {
                self.rest = &s[i + 1..];
                return Some(split(i, eq));
            }
            if b == b'=' && eq.is_none() {
                eq = Some(i);
            }
            i += 1;
        }
        self.rest = b"";
        Some(split(len, eq))
    }
}
impl core::iter::FusedIterator for QueryIter<'_> {}
#[doc = "Parses and validates an RFC 3986 §3.2.3 authority (`Host` header or URI authority) at `span` in `buf` (empty port `host:` yields `port: None`; `CONNECT` authority-form targets reject empty ports)."]
#[inline]
pub fn parse_authority(buf: &[u8], span: Span) -> Result<Authority, SecureError> {
    let (host_len, port, kind) = parse_host_parts(span_bytes(buf, span)?).ok_or(SecureError::MalformedHost)?;
    Ok(Authority { host: Span { off: span.off, len: host_len as u32 }, port, kind })
}
#[doc = "Convenience wrapper around [`parse_authority`] for a standalone byte slice (`off = 0`)."]
#[inline]
pub fn parse_authority_bytes(bytes: &[u8]) -> Result<Authority, SecureError> {
    parse_authority(bytes, Span { off: 0, len: u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedHost)? })
}
#[doc = "Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` with configurable browser-target leniency."]
#[inline]
pub fn parse_target_with_browser(buf: &[u8], span: Span, allow_browser_target: bool) -> Result<ParsedTarget, SecureError> {
    let ps = span_bytes(buf, span)?;
    parse_target_fast_entry(buf, span, ps, allow_browser_target)
}
#[doc = "Parses and validates an RFC 9112 §3.2 request-target at `span` in `buf` using strict RFC 3986 character rules."]
#[inline]
pub fn parse_target(buf: &[u8], span: Span) -> Result<ParsedTarget, SecureError> {
    parse_target_with_browser(buf, span, false)
}
#[doc = "Convenience wrapper around [`parse_target`] for a standalone byte slice (`off = 0`)."]
#[inline]
pub fn parse_target_bytes(bytes: &[u8]) -> Result<ParsedTarget, SecureError> {
    parse_target_fast_entry(bytes, Span { off: 0, len: u32::try_from(bytes.len()).map_err(|_| SecureError::MalformedRequestTarget)? }, bytes, false)
}
#[doc = "Validates and splits a path-and-query span in `buf` into [`PathAndQuery`]."]
#[inline]
pub fn parse_path_and_query(buf: &[u8], span: Span) -> Result<PathAndQuery, SecureError> {
    let ps = span_bytes(buf, span)?;
    bail_if!(ps.is_empty(), SecureError::MalformedRequestTarget);
    parse_pq_inner(buf, span.off as usize, ps.len(), span.off, false)
}
impl_error_display!(UriNormalizeError { InvalidPercentEncoding => "invalid percent-encoding sequence", EmbeddedNul => "embedded NUL byte in URI", PathTraversal => "URI path traversal past root", PathTooDeep => "URI path segment nesting depth exceeded", BufferTooSmall => "destination buffer too small for normalized URI" });
impl From<SinkOverflow> for UriNormalizeError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::BufferTooSmall
    }
}
impl<'a> Decoded<'a> {
    #[doc = "Returns `true` when the zero-copy fast path was taken."]
    #[inline(always)]
    pub const fn is_borrowed(&self) -> bool {
        matches!(self, Self::Borrowed(_))
    }
    #[doc = "Returns the borrowed input slice if the zero-copy fast path was taken."]
    #[inline(always)]
    pub const fn as_borrowed(&self) -> Option<&'a [u8]> {
        match *self {
            Self::Borrowed(s) => Some(s),
            Self::Written(_) => None,
        }
    }
    #[doc = "Returns the number of bytes written to the destination sink if the slow path was taken."]
    #[inline(always)]
    pub const fn written_len(&self) -> Option<usize> {
        match *self {
            Self::Borrowed(_) => None,
            Self::Written(n) => Some(n),
        }
    }
}
#[inline(always)]
fn decode_pct(s: &[u8], i: usize) -> Result<u8, UriNormalizeError> {
    let hex = s.get(i + 1..i + 3).ok_or(UriNormalizeError::InvalidPercentEncoding)?;
    let (hi, lo) = (HEX_LUT_STATIC[hex[0] as usize], HEX_LUT_STATIC[hex[1] as usize]);
    bail_if!((hi | lo) == 0xFF, UriNormalizeError::InvalidPercentEncoding);
    let d = (hi << 4) | lo;
    bail_if!(d == 0, UriNormalizeError::EmbeddedNul);
    Ok(d)
}
#[inline(always)]
fn is_dot_segment_at(p: &[u8], d: usize) -> bool {
    match p.get(d + 1) {
        None | Some(b'/') => true,
        Some(b'.') => matches!(p.get(d + 2), None | Some(b'/')),
        _ => false,
    }
}
#[inline(always)]
fn path_bad_pct_nul16(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        r[i] = 1u8.saturating_sub(b) | 1u8.saturating_sub(b ^ b'%');
    }
    r
}
#[inline(always)]
fn scan_path_chunk16<const NORM: bool, const COUNT_SL: bool>(path: &[u8], off: usize, c: &[u8; 16], prev_sl: bool, slashes: &mut usize) -> Result<(Option<usize>, bool), UriNormalizeError> {
    let zp = path_bad_pct_nul16(c);
    if !NORM {
        if !crate::is_nonzero16(zp) {
            return Ok((None, false));
        }
        bail_if!(byte_mask_16(c, 0) != 0, UriNormalizeError::EmbeddedNul);
        return Ok((Some(off + byte_mask_16(c, b'%').trailing_zeros() as usize), false));
    }
    let (sm, dm) = (byte_mask_16(c, b'/'), byte_mask_16(c, b'.'));
    if COUNT_SL {
        *slashes += sm.count_ones() as usize;
    }
    let aft = (sm << 1) | u16::from(prev_sl);
    let (dd, mut da) = (aft & sm, aft & dm);
    if !crate::is_nonzero16(zp) && (dd | da) == 0 {
        return Ok((None, (sm >> 15) != 0));
    }
    bail_if!(byte_mask_16(c, 0) != 0, UriNormalizeError::EmbeddedNul);
    let pm = byte_mask_16(c, b'%');
    let mut dirty = if pm != 0 { off + pm.trailing_zeros() as usize } else { usize::MAX };
    if dd != 0 {
        dirty = dirty.min(off + dd.trailing_zeros() as usize);
    }
    while da != 0 {
        let at = off + da.trailing_zeros() as usize;
        if at >= dirty {
            break;
        } else if is_dot_segment_at(path, at) {
            dirty = at;
            break;
        }
        da &= da - 1;
    }
    Ok(((dirty != usize::MAX).then_some(dirty), (sm >> 15) != 0))
}
#[inline]
fn scan_path_swar<const NORM: bool, const COUNT_SL: bool>(path: &[u8], mut prev_sl: bool) -> Result<(Option<usize>, usize), UriNormalizeError> {
    let (len, mut slashes) = (path.len(), 0usize);
    if len >= 16 {
        let ((chunks, rem), mut i) = (path.as_chunks::<16>(), 0usize);
        for c in chunks {
            let (d, ns) = scan_path_chunk16::<NORM, COUNT_SL>(path, i, c, prev_sl, &mut slashes)?;
            if d.is_some() {
                return Ok((d, slashes));
            }
            (prev_sl, i) = (ns, i + 16);
        }
        if !rem.is_empty() {
            let (tail, mut rem_sl) = (len - 16, 0usize);
            let d = scan_path_chunk16::<NORM, false>(path, tail, chunk16(path, tail), if tail == 0 { prev_sl } else { path[tail - 1] == b'/' }, &mut rem_sl)?.0;
            if NORM && COUNT_SL && d.is_none() {
                slashes += (byte_mask_16(chunk16(path, tail), b'/') >> (i - tail)).count_ones() as usize;
            }
            return Ok((d, slashes));
        }
        return Ok((None, slashes));
    }
    if !COUNT_SL && !prev_sl && len >= 8 {
        let (w0, w1) = (read_le_u64(path, 0), read_le_u64(path, len - 8));
        let mut m = _swar::word_has_mask(w0, 0) | _swar::word_has_mask(w0, b'%') | _swar::word_has_mask(w1, 0) | _swar::word_has_mask(w1, b'%');
        if NORM {
            let (s0, d0) = (_swar::word_has_mask(w0, b'/'), _swar::word_has_mask(w0, b'.'));
            let (s1, d1) = (_swar::word_has_mask(w1, b'/'), _swar::word_has_mask(w1, b'.'));
            m |= ((s0 << 8) & (s0 | d0)) | ((s1 << 8) & (s1 | d1));
        }
        if m == 0 {
            return Ok((None, 0));
        }
    }
    for (i, &b) in path.iter().enumerate() {
        bail_if!(b == 0, UriNormalizeError::EmbeddedNul);
        if b == b'%' {
            return Ok((Some(i), slashes));
        }
        if NORM {
            if b == b'/' {
                if prev_sl {
                    return Ok((Some(i), slashes));
                }
                (prev_sl, slashes) = (true, slashes + 1);
            } else {
                if prev_sl && b == b'.' && is_dot_segment_at(path, i) {
                    return Ok((Some(i), slashes));
                }
                prev_sl = false;
            }
        }
    }
    Ok((None, slashes))
}
#[inline(always)]
fn scan_pct_or_nul_swar(input: &[u8]) -> Result<Option<usize>, UriNormalizeError> {
    Ok(scan_path_swar::<false, false>(input, false)?.0)
}
#[cold]
#[inline(never)]
fn decode_pct_or_form_slow<const FORM: bool>(input: &[u8], first: usize, out: &mut dyn ByteSink) -> Result<usize, UriNormalizeError> {
    if out.is_unbounded() {
        out.reserve(input.len());
    }
    write_atomic(out, |o| {
        if first > 0 {
            o.try_extend_from_slice(&input[..first])?;
        }
        let (mut i, len) = (first, input.len());
        while i < len {
            match input[i] {
                b'%' => {
                    o.try_push(decode_pct(input, i)?)?;
                    i += 3;
                }
                b'+' if FORM => {
                    o.try_push(b' ')?;
                    i += 1;
                }
                _ => match if FORM { scan_form_dirty_swar(&input[i..])? } else { scan_pct_or_nul_swar(&input[i..])? } {
                    Some(rel) => {
                        o.try_extend_from_slice(&input[i..i + rel])?;
                        i += rel;
                    }
                    None => {
                        o.try_extend_from_slice(&input[i..])?;
                        break;
                    }
                },
            }
        }
        Ok(())
    })
}
#[inline(always)]
fn decoded_to_slice<'a, E>(input: &'a [u8], buf: &'a mut [u8], f: impl FnOnce(&'a [u8], &mut SliceSink<'a>) -> Result<Decoded<'a>, E>) -> Result<&'a [u8], E> {
    let mut sink = SliceSink::new(buf);
    match f(input, &mut sink)? {
        Decoded::Borrowed(s) => Ok(s),
        Decoded::Written(_) => Ok(sink.into_written()),
    }
}
#[cfg(feature = "alloc")]
#[inline(always)]
fn decoded_to_cow<'a>(input: &'a [u8], f: impl FnOnce(&'a [u8], &mut Vec<u8>) -> Result<Decoded<'a>, UriNormalizeError>) -> Result<Cow<'a, [u8]>, UriNormalizeError> {
    let mut out = Vec::new();
    match f(input, &mut out)? {
        Decoded::Borrowed(s) => Ok(Cow::Borrowed(s)),
        Decoded::Written(_) => Ok(Cow::Owned(out)),
    }
}
#[doc = "Percent-decodes `input` (RFC 3986 §2.1) using a single-pass SWAR fast path and O(1) hex LUT."]
#[inline]
pub fn percent_decode<'a, S: ByteSink + ?Sized>(input: &'a [u8], out: &mut S) -> Result<Decoded<'a>, UriNormalizeError> {
    match scan_pct_or_nul_swar(input)? {
        None => Ok(Decoded::Borrowed(input)),
        Some(p) => Ok(Decoded::Written(decode_pct_or_form_slow::<false>(input, p, &mut crate::sink::DynSinkRef(out))?)),
    }
}
#[doc = "Percent-decodes `input` into a caller-supplied stack slice `buf`, returning `input` zero-copy when no `%` is present."]
#[inline]
pub fn percent_decode_slice<'a>(input: &'a [u8], buf: &'a mut [u8]) -> Result<&'a [u8], UriNormalizeError> {
    decoded_to_slice(input, buf, percent_decode)
}
#[doc = "Percent-decodes `input`, returning [`Cow::Borrowed`] zero-copy when no `%` is present or [`Cow::Owned`] when decoded."]
#[cfg(feature = "alloc")]
#[inline]
pub fn percent_decode_cow(input: &[u8]) -> Result<Cow<'_, [u8]>, UriNormalizeError> {
    decoded_to_cow(input, percent_decode)
}
/// RFC 3986 character-set bitmask selecting bytes that pass through [`percent_encode`] verbatim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EncodeSet {
    #[doc = "RFC 3986 §2.3 unreserved (`ALPHA / DIGIT / \"-\" / \".\" / \"_\" / \"~\"`)."]
    Unreserved = 1,
    #[doc = "RFC 3986 §3.3 `pchar` without `%` (unreserved + `sub-delims` + `:` + `@`)."]
    PathSegment = 2,
    #[doc = "RFC 3986 §3.3 path (`PathSegment` + `/`)."]
    Path = 4,
    #[doc = "RFC 3986 §3.4 query (`Path` + `?`)."]
    Query = 8,
    #[doc = "RFC 3986 §3.2.1 userinfo (unreserved + `sub-delims` + `:`)."]
    Userinfo = 16,
}
#[inline(always)]
const fn is_encode_safe_flags(b: u8, f: u16, set: EncodeSet) -> bool {
    match set {
        EncodeSet::Unreserved => (f & crate::CF_URI_UNRES) != 0,
        EncodeSet::Query => (f & CF_PCHAR_MASK) == 1,
        EncodeSet::Path => (f & CF_PCHAR_MASK) == 1 && b != b'?',
        EncodeSet::PathSegment => (f & CF_PCHAR_MASK) == 1 && b != b'?' && b != b'/',
        EncodeSet::Userinfo => (f & CF_PCHAR_MASK) == 1 && b != b'?' && b != b'/' && b != b'@',
    }
}
#[inline(always)]
fn is_encode_safe(b: u8, set: EncodeSet) -> bool {
    is_encode_safe_flags(b, crate::CHAR_FLAGS[b as usize], set)
}
#[inline(always)]
const fn is_encode_safe_const(b: u8, set: EncodeSet) -> bool {
    is_encode_safe_flags(b, crate::CHAR_FLAGS_CONST[b as usize], set)
}
#[inline(always)]
fn bad_encode_16(c: &[u8; 16], set: EncodeSet) -> [u8; 16] {
    match set {
        EncodeSet::Unreserved => {
            let (h, mut r) = (bad_host(c), [0u8; 16]);
            for i in 0..16 {
                r[i] = h[i].min(c[i] ^ b'_').min(c[i] ^ b'~');
            }
            r
        }
        EncodeSet::Query => bad_pchar(c),
        EncodeSet::Path => {
            let mut r = bad_pchar(c);
            for i in 0..16 {
                r[i] |= 1u8.saturating_sub(c[i] ^ b'?');
            }
            r
        }
        EncodeSet::PathSegment | EncodeSet::Userinfo => {
            let mut r = bad_pchar(c);
            for i in 0..16 {
                r[i] |= 1u8.saturating_sub(c[i] ^ b'?') | 1u8.saturating_sub(c[i] ^ b'/');
            }
            r
        }
    }
}
#[cold]
#[inline(never)]
fn find_first_encode_unsafe_from(input: &[u8], set: EncodeSet, mut i: usize) -> Option<usize> {
    while i < input.len() {
        if !is_encode_safe(input[i], set) {
            return Some(i);
        }
        i += 1;
    }
    None
}
#[inline(always)]
const fn swar_bad_unreserved8(w: u64) -> u64 {
    (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & swar_out8(w, b'-', b'.') & !_swar::word_has_mask(w, b'_') & !_swar::word_has_mask(w, b'~'))) & 0x8080_8080_8080_8080
}
#[inline(always)]
fn find_first_encode_unsafe(input: &[u8], set: EncodeSet) -> Option<usize> {
    let len = input.len();
    if len >= 16 {
        let ((chunks, rem), mut i) = (input.as_chunks::<16>(), 0usize);
        for c in chunks {
            if crate::is_nonzero16(bad_encode_16(c, set)) {
                return find_first_encode_unsafe_from(input, set, i);
            }
            i += 16;
        }
        return (!rem.is_empty() && crate::is_nonzero16(bad_encode_16(chunk16(input, len - 16), set))).then(|| find_first_encode_unsafe_from(input, set, i)).flatten();
    }
    if matches!(set, EncodeSet::Unreserved) {
        if len >= 8 {
            if (swar_bad_unreserved8(read_le_u64(input, 0)) | swar_bad_unreserved8(read_le_u64(input, len - 8))) == 0 {
                return None;
            }
        } else {
            let mut i = 0usize;
            while i < len {
                if !is_encode_safe(input[i], EncodeSet::Unreserved) {
                    return Some(i);
                }
                i += 1;
            }
            return None;
        }
    }
    find_first_encode_unsafe_from(input, set, 0)
}
#[doc = "Returns the exact byte length produced by [`percent_encode`] for `input` under `set`."]
#[inline]
pub const fn percent_encoded_len(input: &[u8], set: EncodeSet) -> usize {
    let (mut extra, mut i) = (0usize, 0usize);
    while i < input.len() {
        if !is_encode_safe_const(input[i], set) {
            extra += 2;
        }
        i += 1;
    }
    input.len().saturating_add(extra)
}
#[cold]
#[inline(never)]
fn percent_encode_slow<S: ByteSink + ?Sized>(input: &[u8], set: EncodeSet, first: usize, out: &mut S) -> Result<usize, SinkOverflow> {
    if out.is_unbounded() {
        out.reserve(input.len().saturating_add(16));
    }
    write_atomic(out, |o| crate::sink::write_percent_encoded_from(input, first, o, |_| false, |b| is_encode_safe(b, set), SinkOverflow))
}
#[doc = "Percent-encodes `input` (RFC 3986 §2.1) using `set`, returning [`Decoded::Borrowed`] zero-copy when all bytes are already safe."]
#[inline]
pub fn percent_encode<'a, S: ByteSink + ?Sized>(input: &'a [u8], set: EncodeSet, out: &mut S) -> Result<Decoded<'a>, SinkOverflow> {
    match find_first_encode_unsafe(input, set) {
        None => Ok(Decoded::Borrowed(input)),
        Some(i) => Ok(Decoded::Written(percent_encode_slow(input, set, i, out)?)),
    }
}
#[doc = "Percent-encodes `input` into a caller-supplied stack slice `buf`, returning `input` zero-copy when all bytes are safe."]
#[inline]
pub fn percent_encode_slice<'a>(input: &'a [u8], set: EncodeSet, buf: &'a mut [u8]) -> Result<&'a [u8], SinkOverflow> {
    decoded_to_slice(input, buf, |i, s| percent_encode(i, set, s))
}
#[doc = "Percent-encodes `input`, returning [`Cow::Borrowed`] zero-copy when all bytes are safe or [`Cow::Owned`] when encoded."]
#[cfg(feature = "alloc")]
#[inline]
pub fn percent_encode_cow(input: &[u8], set: EncodeSet) -> Cow<'_, [u8]> {
    match find_first_encode_unsafe(input, set) {
        None => Cow::Borrowed(input),
        Some(i) => {
            let mut out = Vec::with_capacity(input.len().saturating_add(16));
            let _ = percent_encode_slow(input, set, i, &mut out);
            Cow::Owned(out)
        }
    }
}
#[inline(always)]
fn bad_form_16(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        r[i] = 1u8.saturating_sub(b) | 1u8.saturating_sub(b ^ b'%') | 1u8.saturating_sub(b ^ b'+');
    }
    r
}
#[cold]
#[inline(never)]
fn form_dirty_at_chunk(c: &[u8; 16], off: usize) -> Result<usize, UriNormalizeError> {
    let rel = (byte_mask_16(c, 0) | byte_mask_16(c, b'%') | byte_mask_16(c, b'+')).trailing_zeros() as usize;
    bail_if!(c[rel] == 0, UriNormalizeError::EmbeddedNul);
    Ok(off + rel)
}
#[inline]
fn scan_form_dirty_swar(input: &[u8]) -> Result<Option<usize>, UriNormalizeError> {
    let len = input.len();
    if len >= 16 {
        let ((chunks, rem), mut i) = (input.as_chunks::<16>(), 0usize);
        for c in chunks {
            if crate::is_nonzero16(bad_form_16(c)) {
                return form_dirty_at_chunk(c, i).map(Some);
            }
            i += 16;
        }
        if !rem.is_empty() {
            let (tail, c) = (len - 16, chunk16(input, len - 16));
            if crate::is_nonzero16(bad_form_16(c)) {
                return form_dirty_at_chunk(c, tail).map(Some);
            }
        }
        return Ok(None);
    }
    if len >= 8 {
        for off in [0usize, len - 8] {
            let w = read_le_u64(input, off);
            let m = _swar::word_has_mask(w, 0) | _swar::word_has_mask(w, b'%') | _swar::word_has_mask(w, b'+');
            if m != 0 {
                let idx = off + (m.trailing_zeros() >> 3) as usize;
                bail_if!(input[idx] == 0, UriNormalizeError::EmbeddedNul);
                return Ok(Some(idx));
            }
            if len == 8 {
                break;
            }
        }
        return Ok(None);
    }
    for (i, &b) in input.iter().enumerate() {
        bail_if!(b == 0, UriNormalizeError::EmbeddedNul);
        if b == b'%' || b == b'+' {
            return Ok(Some(i));
        }
    }
    Ok(None)
}
#[doc = "Decodes a WHATWG `application/x-www-form-urlencoded` component (`+` -> space, `%XX` -> byte, rejecting NUL), returning [`Decoded::Borrowed`] zero-copy when clean."]
#[inline]
pub fn form_decode<'a, S: ByteSink + ?Sized>(input: &'a [u8], out: &mut S) -> Result<Decoded<'a>, UriNormalizeError> {
    match scan_form_dirty_swar(input)? {
        None => Ok(Decoded::Borrowed(input)),
        Some(p) => Ok(Decoded::Written(decode_pct_or_form_slow::<true>(input, p, &mut crate::sink::DynSinkRef(out))?)),
    }
}
#[doc = "Decodes a WHATWG `application/x-www-form-urlencoded` component into `buf`, returning `input` zero-copy when clean."]
#[inline]
pub fn form_decode_slice<'a>(input: &'a [u8], buf: &'a mut [u8]) -> Result<&'a [u8], UriNormalizeError> {
    decoded_to_slice(input, buf, form_decode)
}
#[doc = "Decodes a WHATWG `application/x-www-form-urlencoded` component, returning [`Cow::Borrowed`] zero-copy when clean or [`Cow::Owned`] when decoded."]
#[cfg(feature = "alloc")]
#[inline]
pub fn form_decode_cow(input: &[u8]) -> Result<Cow<'_, [u8]>, UriNormalizeError> {
    decoded_to_cow(input, form_decode)
}
#[cold]
#[inline(never)]
fn find_dirty_path_deep(path: &[u8]) -> Result<Option<usize>, UriNormalizeError> {
    let (dirty, slashes) = scan_path_swar::<true, true>(path, false)?;
    if dirty.is_some() {
        return Ok(dirty);
    }
    bail_if!(slashes + usize::from(path[0] != b'/') - usize::from(path[path.len() - 1] == b'/') > MAX_NORMALIZE_DEPTH, UriNormalizeError::PathTooDeep);
    Ok(None)
}
#[inline(always)]
fn find_dirty_path_swar(path: &[u8]) -> Result<Option<usize>, UriNormalizeError> {
    if path.is_empty() {
        return Ok(None);
    }
    bail_if!(path[0] == 0, UriNormalizeError::EmbeddedNul);
    if path[0] == b'.' && is_dot_segment_at(path, 0) {
        return Ok(Some(0));
    }
    if path.len() >= MAX_NORMALIZE_DEPTH * 2 - 1 {
        return find_dirty_path_deep(path);
    }
    Ok(scan_path_swar::<true, false>(path, false)?.0)
}
#[inline(always)]
fn next_decoded_byte(path: &[u8], i: &mut usize) -> Result<Option<u8>, UriNormalizeError> {
    let Some(&b) = path.get(*i) else { return Ok(None) };
    bail_if!(b == 0, UriNormalizeError::EmbeddedNul);
    if b == b'%' {
        let d = decode_pct(path, *i)?;
        *i += 3;
        return Ok(Some(d));
    }
    *i += 1;
    Ok(Some(b))
}
#[inline(always)]
fn scan_seg_delim_swar(path: &[u8], mut i: usize) -> Result<usize, UriNormalizeError> {
    while i + 8 <= path.len() {
        let w = read_le_u64(path, i);
        let m = _swar::word_has_mask(w, 0) | _swar::word_has_mask(w, b'/') | _swar::word_has_mask(w, b'%');
        if m != 0 {
            let idx = i + (m.trailing_zeros() >> 3) as usize;
            bail_if!(path[idx] == 0, UriNormalizeError::EmbeddedNul);
            return Ok(idx);
        }
        i += 8;
    }
    while i < path.len() {
        let b = path[i];
        bail_if!(b == 0, UriNormalizeError::EmbeddedNul);
        if b == b'/' || b == b'%' {
            return Ok(i);
        }
        i += 1;
    }
    Ok(path.len())
}
#[inline(always)]
fn begin_segment<const CAP: usize>(seg_starts: &mut [u32; CAP], depth: &mut usize, start: usize, out: &mut dyn ByteSink) -> Result<bool, UriNormalizeError> {
    if *depth >= CAP {
        bail_if!(CAP >= MAX_NORMALIZE_DEPTH, UriNormalizeError::PathTooDeep);
        return Ok(false);
    }
    seg_starts[*depth] = u32::try_from(out.len() - start).map_err(|_| UriNormalizeError::BufferTooSmall)?;
    if *depth > 0 {
        out.try_push(b'/')?;
    }
    *depth += 1;
    Ok(true)
}
#[inline(always)]
fn finish_segment_body(path: &[u8], i: &mut usize, trailing_slash: &mut bool, cur: &mut Option<u8>, o: &mut dyn ByteSink) -> Result<(), UriNormalizeError> {
    *trailing_slash = false;
    loop {
        let j = scan_seg_delim_swar(path, *i)?;
        if j > *i {
            o.try_extend_from_slice(&path[*i..j])?;
        }
        if j == path.len() {
            *cur = None;
            return Ok(());
        }
        let is_sl = if path[j] == b'/' {
            *i = j + 1;
            true
        } else {
            let d = decode_pct(path, j)?;
            *i = j + 3;
            if d != b'/' {
                o.try_push(d)?;
                false
            } else {
                true
            }
        };
        if is_sl {
            (*trailing_slash, *cur) = (true, next_decoded_byte(path, i)?);
            return Ok(());
        }
    }
}
#[inline]
fn normalize_main_loop<const CAP: usize>(
    path: &[u8], seg_starts: &mut [u32; CAP], (depth, start): (&mut usize, usize), i: &mut usize, trailing_slash: &mut bool, mut cur: Option<u8>, o: &mut dyn ByteSink,
) -> Result<Option<([u8; 3], u8)>, UriNormalizeError> {
    macro_rules! start_seg {
        ($bytes:expr) => {{
            let sl: &[u8] = $bytes;
            if !begin_segment(seg_starts, depth, start, o)? {
                let mut buf = [0u8; 3];
                buf[..sl.len()].copy_from_slice(sl);
                return Ok(Some((buf, sl.len() as u8)));
            }
            o.try_extend_from_slice(sl)?;
        }};
    }
    while let Some(b) = cur {
        if b == b'/' {
            (*trailing_slash, cur) = (true, next_decoded_byte(path, i)?);
            continue;
        }
        if b == b'.' {
            match next_decoded_byte(path, i)? {
                None => {
                    *trailing_slash = true;
                    break;
                }
                Some(b'/') => {
                    (*trailing_slash, cur) = (true, next_decoded_byte(path, i)?);
                    continue;
                }
                Some(b'.') => match next_decoded_byte(path, i)? {
                    nxt @ (None | Some(b'/')) => {
                        bail_if!(*depth == 0, UriNormalizeError::PathTraversal);
                        *depth -= 1;
                        o.truncate(start + seg_starts[*depth] as usize);
                        *trailing_slash = true;
                        if nxt.is_none() {
                            break;
                        }
                        cur = next_decoded_byte(path, i)?;
                        continue;
                    }
                    Some(c) => start_seg!(&[b'.', b'.', c]),
                },
                Some(c) => start_seg!(&[b'.', c]),
            }
        } else {
            start_seg!(&[b]);
        }
        finish_segment_body(path, i, trailing_slash, &mut cur, o)?;
    }
    if *trailing_slash && *depth > 0 {
        o.try_push(b'/')?;
    }
    Ok(None)
}
#[cold]
#[inline(never)]
fn normalize_resume_deep_prefix(path: &[u8], last_sl: usize, start: usize, mut p: usize, init_segs: &[u32; 64], o: &mut dyn ByteSink) -> Result<(), UriNormalizeError> {
    let (mut seg_starts, mut depth) = ([0u32; MAX_NORMALIZE_DEPTH], 64usize);
    seg_starts[..64].copy_from_slice(init_segs);
    while p < last_sl {
        if path[p] == b'/' {
            bail_if!(depth >= MAX_NORMALIZE_DEPTH, UriNormalizeError::PathTooDeep);
            (seg_starts[depth], depth) = (u32::try_from(p).map_err(|_| UriNormalizeError::BufferTooSmall)?, depth + 1);
        }
        p += 1;
    }
    o.try_extend_from_slice(&path[..last_sl])?;
    let (mut i, mut trailing_slash) = (last_sl + 1, true);
    let cur = next_decoded_byte(path, &mut i)?;
    let _ = normalize_main_loop::<MAX_NORMALIZE_DEPTH>(path, &mut seg_starts, (&mut depth, start), &mut i, &mut trailing_slash, cur, o)?;
    Ok(())
}
#[cold]
#[inline(never)]
fn normalize_resume_deep_loop(path: &[u8], init_segs: &[u32; 64], start: usize, mut i: usize, pending: &[u8], o: &mut dyn ByteSink) -> Result<(), UriNormalizeError> {
    let (mut seg_starts, mut depth) = ([0u32; MAX_NORMALIZE_DEPTH], 64usize);
    seg_starts[..64].copy_from_slice(init_segs);
    let _ = begin_segment(&mut seg_starts, &mut depth, start, o)?;
    o.try_extend_from_slice(pending)?;
    let (mut trailing_slash, mut cur) = (false, None);
    finish_segment_body(path, &mut i, &mut trailing_slash, &mut cur, o)?;
    let _ = normalize_main_loop::<MAX_NORMALIZE_DEPTH>(path, &mut seg_starts, (&mut depth, start), &mut i, &mut trailing_slash, cur, o)?;
    Ok(())
}
#[cold]
#[inline(never)]
fn normalize_path_slow(path: &[u8], dirty: usize, out: &mut dyn ByteSink) -> Result<usize, UriNormalizeError> {
    out.reserve(path.len());
    let start = out.len();
    write_atomic(out, |o| {
        let (mut seg_starts, mut depth) = ([0u32; 64], 0usize);
        let (mut i, mut trailing_slash, cur) = if let Some(last_sl) = path[..dirty].iter().rposition(|&b| b == b'/') {
            if last_sl == 0 {
                o.try_push(b'/')?;
            } else {
                (seg_starts[0], depth) = (u32::from(path[0] == b'/'), 1);
                let mut p = 1usize;
                while p + 16 <= last_sl {
                    let mut m = byte_mask_16(chunk16(path, p), b'/');
                    while m != 0 {
                        let sl_off = p + m.trailing_zeros() as usize;
                        if depth >= 64 {
                            return normalize_resume_deep_prefix(path, last_sl, start, sl_off, &seg_starts, o);
                        }
                        (seg_starts[depth], depth) = (u32::try_from(sl_off).map_err(|_| UriNormalizeError::BufferTooSmall)?, depth + 1);
                        m &= m - 1;
                    }
                    p += 16;
                }
                while p < last_sl {
                    if path[p] == b'/' {
                        if depth >= 64 {
                            return normalize_resume_deep_prefix(path, last_sl, start, p, &seg_starts, o);
                        }
                        (seg_starts[depth], depth) = (u32::try_from(p).map_err(|_| UriNormalizeError::BufferTooSmall)?, depth + 1);
                    }
                    p += 1;
                }
                o.try_extend_from_slice(&path[..last_sl])?;
            }
            let mut idx = last_sl + 1;
            let c = next_decoded_byte(path, &mut idx)?;
            (idx, true, c)
        } else {
            let mut idx = 0usize;
            let Some(first) = next_decoded_byte(path, &mut idx)? else { return Ok(()) };
            let ls = first == b'/';
            if ls {
                o.try_push(b'/')?;
            }
            let c = if ls { next_decoded_byte(path, &mut idx)? } else { Some(first) };
            (idx, ls, c)
        };
        if let Some((buf, len)) = normalize_main_loop::<64>(path, &mut seg_starts, (&mut depth, start), &mut i, &mut trailing_slash, cur, o)? {
            return normalize_resume_deep_loop(path, &seg_starts, start, i, &buf[..len as usize], o);
        }
        Ok(())
    })
}
#[doc = "Normalizes an RFC 3986 URI path with percent-decoding and §5.2.4 dot-segment resolution."]
#[inline]
pub fn normalize_path<'a, S: ByteSink + ?Sized>(path: &'a [u8], out: &mut S) -> Result<Decoded<'a>, UriNormalizeError> {
    match find_dirty_path_swar(path)? {
        None => Ok(Decoded::Borrowed(path)),
        Some(dirty) => Ok(Decoded::Written(normalize_path_slow(path, dirty, &mut crate::sink::DynSinkRef(out))?)),
    }
}
#[doc = "Fast SWAR check returning `true` iff `path` starts with `'/'` and contains no NUL, `%`, `//`, or `.`/`..` dot-segments."]
#[doc(hidden)]
#[inline]
pub fn _is_clean_path(path: &[u8]) -> bool {
    !path.is_empty() && path[0] == b'/' && matches!(scan_path_swar::<true, false>(path, false), Ok((None, _)))
}
#[doc = "Normalizes an RFC 3986 URI path into a caller-supplied stack slice `buf`, returning `path` zero-copy on the fast path."]
#[inline]
pub fn normalize_path_slice<'a>(path: &'a [u8], buf: &'a mut [u8]) -> Result<&'a [u8], UriNormalizeError> {
    decoded_to_slice(path, buf, normalize_path)
}
#[doc = "Normalizes an RFC 3986 URI path, returning [`Cow::Borrowed`] zero-copy when no `%` is present or [`Cow::Owned`] when rewritten."]
#[cfg(feature = "alloc")]
#[inline]
pub fn normalize_path_cow(path: &[u8]) -> Result<Cow<'_, [u8]>, UriNormalizeError> {
    decoded_to_cow(path, normalize_path)
}
#[inline]
pub(crate) fn parse_authority_no_empty_port(s: &[u8]) -> Option<Authority> {
    (!s.is_empty() && s.last() != Some(&b':')).then(|| parse_authority_bytes(s).ok()).flatten()
}
crate::doc_err_enum! { /// Error returned by [`UriBuilder`] when validating or emitting a URI target.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum UriBuildError { MissingComponent => "Required URI component was missing for the selected target form.", "missing required URI component"; InvalidScheme => "URI scheme violated RFC 3986 §3.1 syntax.", "invalid URI scheme"; InvalidHost => "URI host violated RFC 3986 §3.2.2 syntax.", "invalid URI host"; InvalidPort => "URI port was invalid or missing where required.", "invalid URI port"; InvalidPath => "URI path violated RFC 3986 / RFC 9112 syntax.", "invalid URI path"; InvalidQuery => "URI query violated RFC 3986 §3.4 syntax.", "invalid URI query"; InvalidAuthority => "URI authority violated RFC 3986 §3.2 syntax.", "invalid URI authority"; InvalidControlByte => "URI component contained a forbidden control byte, NUL, or fragment `#`.", "forbidden control byte or fragment in URI"; BufferTooSmall => "Destination [`ByteSink`] or slice lacked capacity.", "destination buffer too small for URI"; } }
impl From<SinkOverflow> for UriBuildError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::BufferTooSmall
    }
}
crate::doc_err_enum! { /// Error returned by [`resolve_reference`] and related RFC 3986 §5.2 resolution functions.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum UriResolveError { InvalidBaseUri => "Base URI was not a valid absolute URI with scheme and authority.", "invalid base URI for relative resolution"; InvalidReference => "Relative or absolute URI reference contained invalid syntax or control bytes.", "invalid URI reference"; EmbeddedNul => "URI or reference contained an embedded NUL byte.", "embedded NUL byte in URI reference"; PathTooDeep => "Resolved URI path exceeded maximum segment nesting depth (`256`).", "resolved URI path exceeds maximum nesting depth"; BufferTooSmall => "Destination [`ByteSink`] or slice lacked capacity.", "destination buffer too small for resolved URI"; } }
impl From<SinkOverflow> for UriResolveError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::BufferTooSmall
    }
}
#[inline(always)]
fn has_ctl_or_frag(s: &[u8]) -> bool {
    s.iter().any(|&b| b < 0x20 || b == 0x7F || b == b'#')
}
#[inline(always)]
fn write_opt_port(port: Option<u16>, out: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
    if let Some(p) = port {
        out.try_push(b':')?;
        crate::write_u64_sink(p as u64, out)?;
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn classify_build_err(s: &[u8], err: UriBuildError) -> UriBuildError {
    if has_ctl_or_frag(s) {
        UriBuildError::InvalidControlByte
    } else {
        err
    }
}
#[inline]
fn path_no_query_valid(path: &[u8]) -> bool {
    let len = path.len();
    if len == 0 {
        return true;
    }
    if len >= 16 {
        return pchar_long_scan(path, false) == Some(None);
    }
    pchar_fast_no_query(path, 0, len) || pchar_scalar_scan::<true>(path, false, None, 0) == Some(None)
}
#[inline]
fn validate_host_parts(host: &[u8]) -> Result<(&[u8], bool), UriBuildError> {
    bail_if!(host.is_empty(), UriBuildError::InvalidHost);
    if host[0] != b'[' && crate::_swar::find_byte_swar(host, b':').is_some() && is_bare_ipv6(host) {
        return Ok((host, true));
    }
    let Some((hl, port, _)) = parse_host_parts(host) else {
        return Err(classify_build_err(host, UriBuildError::InvalidHost));
    };
    if hl != host.len() || port.is_some() {
        return Err(classify_build_err(host, UriBuildError::InvalidHost));
    }
    Ok((host, false))
}
#[inline]
fn validate_build_path(path: &[u8]) -> Result<(), UriBuildError> {
    if !path_no_query_valid(path) {
        return Err(classify_build_err(path, UriBuildError::InvalidPath));
    }
    Ok(())
}
#[inline]
fn validate_build_query(query: &[u8]) -> Result<(), UriBuildError> {
    if !pchar_valid(query, false) {
        return Err(classify_build_err(query, UriBuildError::InvalidQuery));
    }
    Ok(())
}
struct ValidatedUri<'a> {
    form: TargetForm,
    scheme: Option<&'a [u8]>,
    host: Option<&'a [u8]>,
    bracket_ipv6: bool,
    port: Option<u16>,
    path: Option<&'a [u8]>,
    query: Option<&'a [u8]>,
    total_len: usize,
}
impl ValidatedUri<'_> {
    #[inline]
    fn write_to_slice(&self, dst: &mut [u8]) {
        if matches!(self.form, TargetForm::Asterisk) {
            dst[0] = b'*';
            return;
        }
        let mut pos = 0usize;
        if let Some(s) = self.scheme {
            dst[pos..pos + s.len()].copy_from_slice(s);
            pos += s.len();
            dst[pos..pos + 3].copy_from_slice(b"://");
            pos += 3;
        }
        if let Some(h) = self.host {
            if self.bracket_ipv6 {
                dst[pos] = b'[';
                pos += 1;
                dst[pos..pos + h.len()].copy_from_slice(h);
                pos += h.len();
                dst[pos] = b']';
                pos += 1;
            } else {
                dst[pos..pos + h.len()].copy_from_slice(h);
                pos += h.len();
            }
        }
        if let Some(p) = self.port {
            dst[pos] = b':';
            pos += 1;
            if let Some(n) = crate::_swar::write_u64_slice(p as u64, &mut dst[pos..]) {
                pos += n;
            }
        }
        if let Some(p) = self.path {
            dst[pos..pos + p.len()].copy_from_slice(p);
            pos += p.len();
        }
        if let Some(q) = self.query {
            dst[pos] = b'?';
            pos += 1;
            dst[pos..pos + q.len()].copy_from_slice(q);
        }
    }
    #[inline(never)]
    fn write_long_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, UriBuildError> {
        if out.is_unbounded() {
            out.reserve(self.total_len);
        }
        write_atomic(out, |s| {
            if matches!(self.form, TargetForm::Asterisk) {
                s.try_push(b'*')?;
                return Ok(());
            }
            if let Some(sc) = self.scheme {
                s.try_extend_from_slice(sc)?;
                s.try_extend_from_slice(b"://")?;
            }
            if let Some(h) = self.host {
                if self.bracket_ipv6 {
                    s.try_push(b'[')?;
                    s.try_extend_from_slice(h)?;
                    s.try_push(b']')?;
                } else {
                    s.try_extend_from_slice(h)?;
                }
            }
            write_opt_port(self.port, s)?;
            if let Some(p) = self.path {
                s.try_extend_from_slice(p)?;
            }
            if let Some(q) = self.query {
                s.try_push(b'?')?;
                s.try_extend_from_slice(q)?;
            }
            Ok(())
        })
    }
}
#[doc = "Borrowed, zero-allocation builder for validated RFC 9112 §3.2 HTTP request-targets.\n\nSupports origin-form, absolute-form, authority-form, and asterisk-form targets, automatically brackets bare IPv6 host literals, and emits bytes transactionally into any [`ByteSink`]."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UriBuilder<'a> {
    scheme: Option<&'a [u8]>,
    authority_raw: Option<&'a [u8]>,
    host: Option<&'a [u8]>,
    port: Option<u16>,
    path: Option<&'a [u8]>,
    query: Option<&'a [u8]>,
    asterisk: bool,
}
impl<'a> UriBuilder<'a> {
    #[doc = "Creates an empty [`UriBuilder`]."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { scheme: None, authority_raw: None, host: None, port: None, path: None, query: None, asterisk: false }
    }
    #[doc = "Creates a [`UriBuilder`] configured for RFC 9112 §3.2.4 asterisk-form (`*`)."]
    #[inline(always)]
    pub const fn asterisk() -> Self {
        Self { asterisk: true, ..Self::new() }
    }
    #[doc = "Seeds a [`UriBuilder`] from an existing [`ParsedTarget`] and its backing buffer `buf`."]
    #[inline]
    pub fn from_parsed(target: ParsedTarget, buf: &'a [u8]) -> Self {
        if matches!(target.form, TargetForm::Asterisk) {
            return Self::asterisk();
        }
        let mut b = Self { scheme: target.scheme_slice(buf), ..Self::new() };
        if let Some(a) = target.authority {
            (b.host, b.port) = (Some(a.host_slice(buf)), a.port);
        }
        if let Some(pq) = target.path_and_query {
            (b.path, b.query) = (Some(pq.path_slice(buf)), pq.query_slice(buf));
        }
        b
    }
    #[doc = "Sets the URI scheme (e.g. `b\"https\"`)."]
    #[inline(always)]
    pub const fn scheme(mut self, scheme: &'a [u8]) -> Self {
        (self.scheme, self.asterisk) = (Some(scheme), false);
        self
    }
    #[doc = "Sets the raw URI authority (`host[:port]` or `[IPv6][:port]`), clearing any prior `host` or `port`."]
    #[inline(always)]
    pub const fn authority(mut self, authority: &'a [u8]) -> Self {
        (self.authority_raw, self.host, self.port, self.asterisk) = (Some(authority), None, None, false);
        self
    }
    #[doc = "Sets the URI host (reg-name, IPv4, bracketed `[IPv6]`, or bare IPv6 which will be auto-bracketed)."]
    #[inline(always)]
    pub const fn host(mut self, host: &'a [u8]) -> Self {
        (self.host, self.authority_raw, self.asterisk) = (Some(host), None, false);
        self
    }
    #[doc = "Sets the numeric TCP port."]
    #[inline(always)]
    pub const fn port(mut self, port: u16) -> Self {
        (self.port, self.asterisk) = (Some(port), false);
        self
    }
    #[doc = "Clears any previously configured port."]
    #[inline(always)]
    pub const fn clear_port(mut self) -> Self {
        self.port = None;
        self
    }
    #[doc = "Sets the URI path component (without `?query`)."]
    #[inline(always)]
    pub const fn path(mut self, path: &'a [u8]) -> Self {
        (self.path, self.asterisk) = (Some(path), false);
        self
    }
    #[doc = "Sets the URI query component (without leading `?`)."]
    #[inline(always)]
    pub const fn query(mut self, query: &'a [u8]) -> Self {
        (self.query, self.asterisk) = (Some(query), false);
        self
    }
    #[doc = "Sets both path and optional query from a combined `path[?query]` slice."]
    #[inline]
    pub fn path_and_query(mut self, pq: &'a [u8]) -> Self {
        let (p, q) = crate::split_byte_swar(pq, b'?');
        (self.path, self.query, self.asterisk) = (Some(p), q, false);
        self
    }
    #[inline]
    fn validate_authority(&self, require_port: bool) -> Result<(&'a [u8], bool, Option<u16>), UriBuildError> {
        if let Some(auth) = self.authority_raw {
            let Some((hl, parsed_port, _)) = parse_host_parts(auth) else {
                return Err(classify_build_err(auth, UriBuildError::InvalidAuthority));
            };
            let p = self.port.or(parsed_port);
            if require_port {
                ensure!(p.is_some(), UriBuildError::InvalidPort);
            }
            Ok((&auth[..hl], false, p))
        } else if let Some(host) = self.host {
            if require_port {
                ensure!(self.port.is_some(), UriBuildError::InvalidPort);
            }
            let (h, bracket) = validate_host_parts(host)?;
            Ok((h, bracket, self.port))
        } else {
            Err(UriBuildError::MissingComponent)
        }
    }
    #[inline]
    fn validate(&self) -> Result<ValidatedUri<'a>, UriBuildError> {
        let no_other = self.scheme.is_none() && self.host.is_none() && self.authority_raw.is_none() && self.port.is_none() && self.query.is_none();
        if self.asterisk || (self.path == Some(b"*") && no_other) {
            ensure!(no_other, UriBuildError::InvalidPath);
            return Ok(ValidatedUri { form: TargetForm::Asterisk, scheme: None, host: None, bracket_ipv6: false, port: None, path: None, query: None, total_len: 1 });
        }
        if let Some(scheme) = self.scheme {
            if !scheme_valid(scheme) {
                return Err(classify_build_err(scheme, UriBuildError::InvalidScheme));
            }
            let (host, bracket_ipv6, port) = self.validate_authority(false)?;
            let path = match self.path {
                Some(p) if !p.is_empty() => {
                    ensure!(p[0] == b'/', UriBuildError::InvalidPath);
                    validate_build_path(p)?;
                    Some(p)
                }
                _ => None,
            };
            if let Some(q) = self.query {
                validate_build_query(q)?;
            }
            let mut total_len = scheme.len() + 3 + host.len() + if bracket_ipv6 { 2 } else { 0 };
            if let Some(p) = port {
                total_len += 1 + crate::_swar::u64_dec_len(p as u64) as usize;
            }
            if let Some(p) = path {
                total_len += p.len();
            }
            if let Some(q) = self.query {
                total_len += 1 + q.len();
            }
            return Ok(ValidatedUri { form: TargetForm::Absolute, scheme: Some(scheme), host: Some(host), bracket_ipv6, port, path, query: self.query, total_len });
        }
        if self.host.is_some() || self.authority_raw.is_some() {
            ensure!(self.path.is_none() && self.query.is_none(), UriBuildError::MissingComponent);
            let (host, bracket_ipv6, port) = self.validate_authority(true)?;
            let mut total_len = host.len() + if bracket_ipv6 { 2 } else { 0 };
            if let Some(p) = port {
                total_len += 1 + crate::_swar::u64_dec_len(p as u64) as usize;
            }
            return Ok(ValidatedUri { form: TargetForm::Authority, scheme: None, host: Some(host), bracket_ipv6, port, path: None, query: None, total_len });
        }
        ensure!(self.port.is_none(), UriBuildError::MissingComponent);
        let path = self.path.ok_or(UriBuildError::MissingComponent)?;
        ensure!(!path.is_empty() && path[0] == b'/' && path.get(1) != Some(&b'/'), UriBuildError::InvalidPath);
        validate_build_path(path)?;
        if let Some(q) = self.query {
            validate_build_query(q)?;
        }
        let total_len = path.len() + self.query.map_or(0, |q| 1 + q.len());
        Ok(ValidatedUri { form: TargetForm::Origin, scheme: None, host: None, bracket_ipv6: false, port: None, path: Some(path), query: self.query, total_len })
    }
    #[inline]
    pub(crate) fn write_into_with_form<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<(usize, TargetForm), UriBuildError> {
        let v = self.validate()?;
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(v.total_len)
        {
            v.write_to_slice(dst);
            return Ok((v.total_len, v.form));
        }
        v.write_long_dyn(&mut crate::sink::DynSinkRef(out)).map(|n| (n, v.form))
    }
    #[doc = "Validates all components and transactionally writes the formatted URI into `out`."]
    #[inline]
    pub fn write_into<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, UriBuildError> {
        self.write_into_with_form(out).map(|(n, _)| n)
    }
    #[doc = "Validates and formats this URI into a caller-supplied stack slice `dst`."]
    #[inline]
    pub fn write_slice<'b>(&self, dst: &'b mut [u8]) -> Result<&'b [u8], UriBuildError> {
        let v = self.validate()?;
        let out = dst.get_mut(..v.total_len).ok_or(UriBuildError::BufferTooSmall)?;
        v.write_to_slice(out);
        Ok(&dst[..v.total_len])
    }
    #[doc = "Validates and formats this URI into a newly allocated `Vec<u8>`."]
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn build_vec(&self) -> Result<Vec<u8>, UriBuildError> {
        let v = self.validate()?;
        let mut out = Vec::with_capacity(v.total_len);
        v.write_long_dyn(&mut out)?;
        Ok(out)
    }
}
#[inline(always)]
fn check_ref_bytes(s: &[u8]) -> Result<(), UriResolveError> {
    if crate::is_all_vchar_sp(s) {
        return Ok(());
    }
    for &b in s {
        bail_if!(b == 0, UriResolveError::EmbeddedNul);
        bail_if!(b < 0x20 || b == 0x7F, UriResolveError::InvalidReference);
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn invalid_ref_or_nul(tail: &[u8]) -> UriResolveError {
    if crate::_swar::find_byte_swar(tail, 0).is_some() {
        UriResolveError::EmbeddedNul
    } else {
        UriResolveError::InvalidReference
    }
}
#[inline(always)]
fn is_ref_path_sep(b: Option<&u8>) -> bool {
    matches!(b, None | Some(b'/' | b'?' | b'#'))
}
#[inline(always)]
fn is_dot_segment_in_ref(s: &[u8], d: usize) -> bool {
    (d == 0 || s[d - 1] == b'/') && (is_ref_path_sep(s.get(d + 1)) || (s.get(d + 1) == Some(&b'.') && is_ref_path_sep(s.get(d + 2))))
}
type ScannedRefPq<'a> = (&'a [u8], Option<&'a [u8]>, bool);
#[inline]
fn scan_ref_pq_single_pass(s: &[u8], mut i: usize) -> Result<ScannedRefPq<'_>, UriResolveError> {
    let (len, mut query_pos, mut path_has_dot_seg, mut end) = (s.len(), None, false, s.len());
    while i < len {
        while i + 16 <= len {
            let c = chunk16(s, i);
            if u128::from_ne_bytes(bad_pchar(c)) != 0 {
                break;
            }
            if query_pos.is_none() {
                let qm = byte_mask_16(c, b'?');
                if qm != 0 {
                    query_pos = Some(i + qm.trailing_zeros() as usize);
                }
                if !path_has_dot_seg {
                    let mut dm = byte_mask_16(c, b'.');
                    let q_lim = query_pos.unwrap_or(usize::MAX);
                    while dm != 0 {
                        let pos = i + dm.trailing_zeros() as usize;
                        if pos >= q_lim {
                            break;
                        }
                        if is_dot_segment_in_ref(s, pos) {
                            path_has_dot_seg = true;
                            break;
                        }
                        dm &= dm - 1;
                    }
                }
            }
            i += 16;
        }
        while i + 8 <= len {
            let w = read_le_u64(s, i);
            if _swar_bad_pchar8(w) != 0 {
                break;
            }
            if query_pos.is_none() {
                let qm = _swar::word_has_mask(w, b'?');
                if qm != 0 {
                    query_pos = Some(i + (qm.trailing_zeros() >> 3) as usize);
                }
                if !path_has_dot_seg {
                    let mut dm = _swar::word_has_mask(w, b'.');
                    let q_lim = query_pos.unwrap_or(usize::MAX);
                    while dm != 0 {
                        let pos = i + (dm.trailing_zeros() >> 3) as usize;
                        if pos >= q_lim {
                            break;
                        }
                        if is_dot_segment_in_ref(s, pos) {
                            path_has_dot_seg = true;
                            break;
                        }
                        dm &= dm - 1;
                    }
                }
            }
            i += 8;
        }
        if i == len {
            break;
        }
        let b = s[i];
        if b == b'#' {
            check_ref_bytes(&s[i + 1..])?;
            end = i;
            break;
        }
        if b == 0 {
            return Err(UriResolveError::EmbeddedNul);
        }
        if b < 0x20 || b == 0x7F {
            return Err(UriResolveError::InvalidReference);
        }
        if b == b'%' {
            if !hex2_ok(s, i) {
                return Err(invalid_ref_or_nul(&s[i + 1..]));
            }
            i += 3;
            continue;
        }
        if (CHAR_FLAGS[b as usize] & CF_PCHAR_MASK) != 1 {
            return Err(invalid_ref_or_nul(&s[i + 1..]));
        }
        if query_pos.is_none() {
            if b == b'?' {
                query_pos = Some(i);
            } else if b == b'.' && !path_has_dot_seg && is_dot_segment_in_ref(s, i) {
                path_has_dot_seg = true;
            }
        }
        i += 1;
    }
    Ok(match query_pos {
        Some(q) => (&s[..q], Some(&s[q + 1..end]), path_has_dot_seg),
        None => (&s[..end], None, path_has_dot_seg),
    })
}
#[inline]
fn split_ref_head_no_frag(s: &[u8]) -> Result<&[u8], UriResolveError> {
    let mut i = 0usize;
    while i + 8 <= s.len() {
        let w = read_le_u64(s, i);
        let m = crate::swar_bad_vchar8(w) | _swar::word_has_mask(w, b'#');
        if m != 0 {
            i += (m.trailing_zeros() >> 3) as usize;
            break;
        }
        i += 8;
    }
    while i < s.len() {
        let b = s[i];
        if b == b'#' {
            check_ref_bytes(&s[i + 1..])?;
            return Ok(&s[..i]);
        }
        bail_if!(b == 0, UriResolveError::EmbeddedNul);
        bail_if!(b < 0x20 || b == 0x7F, UriResolveError::InvalidReference);
        i += 1;
    }
    Ok(s)
}
enum ParsedRef<'a> {
    Scheme(&'a [u8], &'a [u8]),
    Network(&'a [u8]),
    Relative(&'a [u8], Option<&'a [u8]>, bool),
}
#[inline]
fn parse_ref_single_pass(reference: &[u8]) -> Result<ParsedRef<'_>, UriResolveError> {
    if reference.starts_with(b"//") {
        let no_frag = split_ref_head_no_frag(reference)?;
        return Ok(ParsedRef::Network(&no_frag[2..]));
    }
    let mut resume = 0usize;
    if reference.first().is_some_and(u8::is_ascii_alphabetic) {
        let mut i = 1usize;
        while i < reference.len() {
            let b = reference[i];
            if b == b':' {
                let no_frag = split_ref_head_no_frag(&reference[i + 1..])?;
                return Ok(ParsedRef::Scheme(&reference[..i], no_frag));
            }
            if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
                break;
            }
            i += 1;
        }
        resume = i;
    }
    let (r_path, r_query, has_dot_seg) = scan_ref_pq_single_pass(reference, resume)?;
    Ok(ParsedRef::Relative(r_path, r_query, has_dot_seg))
}
#[inline(always)]
fn pair_byte(a: &[u8], b: &[u8], i: usize) -> u8 {
    if i < a.len() {
        a[i]
    } else {
        b[i - a.len()]
    }
}
#[inline(always)]
fn write_pair_range<S: ByteSink + ?Sized>(a: &[u8], b: &[u8], start: usize, end: usize, out: &mut S) -> Result<(), SinkOverflow> {
    if end <= a.len() {
        out.try_extend_from_slice(&a[start..end])
    } else if start >= a.len() {
        out.try_extend_from_slice(&b[start - a.len()..end - a.len()])
    } else {
        out.try_extend_from_slice(&a[start..])?;
        out.try_extend_from_slice(&b[..end - a.len()])
    }
}
#[inline]
fn slice_has_dot_segment(a: &[u8]) -> bool {
    let mut off = 0usize;
    while let Some(rel) = crate::_swar::find_byte_swar(&a[off..], b'.') {
        let i = off + rel;
        if (i == 0 || a[i - 1] == b'/') && is_dot_segment_at(a, i) {
            return true;
        }
        off = i + 1;
    }
    false
}
#[cold]
#[inline(never)]
fn remove_dot_segments_pair_inner(a: &[u8], b: &[u8], seg_starts: &mut [usize], out: &mut dyn ByteSink) -> Result<bool, UriResolveError> {
    let total = a.len().saturating_add(b.len());
    let mut depth = 0usize;
    let has_leading = pair_byte(a, b, 0) == b'/';
    let mut i = usize::from(has_leading);
    let mut trailing_slash = has_leading && total == 1;
    while i < total {
        let start = i;
        while i < total && pair_byte(a, b, i) != b'/' {
            i += 1;
        }
        let seg_len = i - start;
        let had_slash = i < total;
        if had_slash {
            i += 1;
        }
        if seg_len == 1 && pair_byte(a, b, start) == b'.' {
            trailing_slash = true;
            continue;
        }
        if seg_len == 2 && pair_byte(a, b, start) == b'.' && pair_byte(a, b, start + 1) == b'.' {
            if depth > 0 {
                depth -= 1;
                out.truncate(seg_starts[depth]);
            }
            trailing_slash = true;
            continue;
        }
        if seg_len == 0 && !had_slash {
            trailing_slash = true;
            break;
        }
        if depth >= seg_starts.len() {
            bail_if!(seg_starts.len() >= MAX_NORMALIZE_DEPTH, UriResolveError::PathTooDeep);
            return Ok(false);
        }
        seg_starts[depth] = out.len();
        if has_leading || depth > 0 {
            out.try_push(b'/')?;
        }
        if seg_len > 0 {
            write_pair_range(a, b, start, start + seg_len, out)?;
        }
        depth += 1;
        trailing_slash = had_slash;
    }
    if trailing_slash && (depth > 0 || has_leading) {
        out.try_push(b'/')?;
    }
    Ok(true)
}
#[cold]
#[inline(never)]
fn remove_dot_segments_pair_slow(a: &[u8], b: &[u8], out: &mut dyn ByteSink) -> Result<(), UriResolveError> {
    let base_out = out.len();
    let mut seg_starts = [0usize; 32];
    if remove_dot_segments_pair_inner(a, b, &mut seg_starts, out)? {
        return Ok(());
    }
    out.truncate(base_out);
    let mut deep = [0usize; MAX_NORMALIZE_DEPTH];
    let _ = remove_dot_segments_pair_inner(a, b, &mut deep, out)?;
    Ok(())
}
#[inline(always)]
fn count_slashes_simd(s: &[u8]) -> usize {
    let ((chunks, rem), mut n) = (s.as_chunks::<16>(), 0usize);
    for c in chunks {
        n += crate::byte_mask_16(c, b'/').count_ones() as usize;
    }
    for &b in rem {
        n += usize::from(b == b'/');
    }
    n
}
#[cold]
#[inline(never)]
fn check_pair_depth(a: &[u8], b: &[u8]) -> Result<(), UriResolveError> {
    let total = a.len().saturating_add(b.len());
    if total == 0 {
        return Ok(());
    }
    let lead = usize::from(pair_byte(a, b, 0) == b'/');
    let slashes = count_slashes_simd(a) + count_slashes_simd(b) - lead;
    let trailing = usize::from(total > lead && pair_byte(a, b, total - 1) != b'/');
    bail_if!(slashes + trailing > MAX_NORMALIZE_DEPTH, UriResolveError::PathTooDeep);
    Ok(())
}
#[inline]
fn remove_dot_segments_pair(a: &[u8], b: &[u8], b_has_dot_seg: bool, out: &mut dyn ByteSink) -> Result<(), UriResolveError> {
    let total = a.len().saturating_add(b.len());
    if total == 0 {
        return Ok(());
    }
    if !b_has_dot_seg && !slice_has_dot_segment(a) {
        if total >= MAX_NORMALIZE_DEPTH {
            check_pair_depth(a, b)?;
        }
        out.try_extend_from_slice(a)?;
        out.try_extend_from_slice(b)?;
        return Ok(());
    }
    remove_dot_segments_pair_slow(a, b, out)
}
#[inline]
fn write_resolved_pq(pq: &[u8], s: &mut dyn ByteSink) -> Result<(), UriResolveError> {
    let (r_path, r_query, has_dot_seg) = scan_ref_pq_single_pass(pq, 0)?;
    remove_dot_segments_pair(b"", r_path, has_dot_seg, s)?;
    if let Some(q) = r_query {
        s.try_push(b'?')?;
        s.try_extend_from_slice(q)?;
    }
    Ok(())
}
#[inline]
fn write_resolved_auth_pq(rest: &[u8], s: &mut dyn ByteSink) -> Result<(), UriResolveError> {
    let a_end = find_auth_end_swar(rest);
    let auth = &rest[..a_end];
    ensure!(parse_host_parts(auth).is_some(), UriResolveError::InvalidReference);
    s.try_extend_from_slice(auth)?;
    write_resolved_pq(&rest[a_end..], s)
}
#[inline]
fn write_scheme_ref(r_scheme: &[u8], after_colon: &[u8], s: &mut dyn ByteSink) -> Result<(), UriResolveError> {
    s.try_extend_from_slice(r_scheme)?;
    s.try_push(b':')?;
    if let Some(rest) = after_colon.strip_prefix(b"//") {
        s.try_extend_from_slice(b"//")?;
        return write_resolved_auth_pq(rest, s);
    }
    write_resolved_pq(after_colon, s)
}
#[inline]
fn write_merged_relative_pq(base_path: &[u8], base_query: Option<&[u8]>, r_path: &[u8], r_query: Option<&[u8]>, r_has_dot_seg: bool, force_slash: bool, s: &mut dyn ByteSink) -> Result<(), UriResolveError> {
    if r_path.is_empty() {
        if force_slash && base_path.is_empty() {
            s.try_push(b'/')?;
        } else {
            s.try_extend_from_slice(base_path)?;
        }
        if let Some(q) = r_query.or(base_query) {
            s.try_push(b'?')?;
            s.try_extend_from_slice(q)?;
        }
        return Ok(());
    }
    let fallback_dir = if force_slash { &b"/"[..] } else { &b""[..] };
    let (a, b) = if r_path[0] == b'/' {
        (&b""[..], r_path)
    } else if base_path.is_empty() {
        (&b"/"[..], r_path)
    } else {
        (base_path.iter().rposition(|&c| c == b'/').map_or(fallback_dir, |pos| &base_path[..=pos]), r_path)
    };
    let path_start = s.len();
    remove_dot_segments_pair(a, b, r_has_dot_seg, s)?;
    if force_slash && s.len() == path_start {
        s.try_push(b'/')?;
    }
    if let Some(q) = r_query {
        s.try_push(b'?')?;
        s.try_extend_from_slice(q)?;
    }
    Ok(())
}
#[inline(never)]
fn resolve_parsed_reference_dyn(base: ParsedTarget, base_buf: &[u8], reference: &[u8], out: &mut dyn ByteSink) -> Result<usize, UriResolveError> {
    ensure!(matches!(base.form, TargetForm::Absolute), UriResolveError::InvalidBaseUri);
    let base_scheme = base.scheme_slice(base_buf).ok_or(UriResolveError::InvalidBaseUri)?;
    let base_auth = base.authority.ok_or(UriResolveError::InvalidBaseUri)?;
    let base_host = base_auth.host_slice(base_buf);
    let base_path = base.path_slice(base_buf).unwrap_or(b"");
    let base_query = base.query_slice(base_buf);
    let parsed_ref = parse_ref_single_pass(reference)?;
    write_atomic(out, |s| match parsed_ref {
        ParsedRef::Scheme(r_scheme, after_colon) => write_scheme_ref(r_scheme, after_colon, s),
        ParsedRef::Network(rest) => {
            s.try_extend_from_slice(base_scheme)?;
            s.try_extend_from_slice(b"://")?;
            write_resolved_auth_pq(rest, s)
        }
        ParsedRef::Relative(r_path, r_query, r_has_dot_seg) => {
            s.try_extend_from_slice(base_scheme)?;
            s.try_extend_from_slice(b"://")?;
            s.try_extend_from_slice(base_host)?;
            write_opt_port(base_auth.port, s)?;
            write_merged_relative_pq(base_path, base_query, r_path, r_query, r_has_dot_seg, false, s)
        }
    })
}
#[cfg(feature = "alloc")]
#[inline(never)]
pub(crate) fn resolve_origin_redirect_into(cur_origin: &[u8], reference: &[u8], out: &mut dyn ByteSink) -> Result<usize, UriResolveError> {
    let parsed_ref = parse_ref_single_pass(reference)?;
    write_atomic(out, |s| match parsed_ref {
        ParsedRef::Scheme(r_scheme, after_colon) => write_scheme_ref(r_scheme, after_colon, s),
        ParsedRef::Network(_) => Err(UriResolveError::InvalidReference),
        ParsedRef::Relative(r_path, r_query, r_has_dot_seg) => {
            let (base_path, base_query) = crate::split_byte_swar(cur_origin, b'?');
            write_merged_relative_pq(base_path, base_query, r_path, r_query, r_has_dot_seg, true, s)
        }
    })
}
#[doc = "Resolves an RFC 3986 §5.2 URI reference against a pre-parsed absolute [`ParsedTarget`] in a single transactional pass.\n\nStrips any `#fragment` component per RFC 9112 request-target rules, preserves valid `%XX` escapes without double-decoding, and enforces `MAX_NORMALIZE_DEPTH` (`256`)."]
#[inline]
pub fn resolve_parsed_reference<S: ByteSink + ?Sized>(base: ParsedTarget, base_buf: &[u8], reference: &[u8], out: &mut S) -> Result<usize, UriResolveError> {
    resolve_parsed_reference_dyn(base, base_buf, reference, &mut crate::sink::DynSinkRef(out))
}
#[doc = "Resolves an RFC 3986 §5.2 URI `reference` against an absolute `base` URI into `out` in a single pass."]
#[inline]
pub fn resolve_reference<S: ByteSink + ?Sized>(base: &[u8], reference: &[u8], out: &mut S) -> Result<usize, UriResolveError> {
    let parsed = match parse_target_bytes(base) {
        Ok(p) => p,
        Err(_) => return Err(if base.contains(&0) { UriResolveError::EmbeddedNul } else { UriResolveError::InvalidBaseUri }),
    };
    resolve_parsed_reference(parsed, base, reference, out)
}
#[doc = "Alias for [`resolve_reference`] writing the resolved URI into `out`."]
#[inline]
pub fn resolve_reference_into<S: ByteSink + ?Sized>(base: &[u8], reference: &[u8], out: &mut S) -> Result<usize, UriResolveError> {
    resolve_reference(base, reference, out)
}
#[doc = "Resolves an RFC 3986 §5.2 URI `reference` against an absolute `base` URI into a stack slice `dst`."]
#[inline]
pub fn resolve_reference_slice<'a>(base: &[u8], reference: &[u8], dst: &'a mut [u8]) -> Result<&'a [u8], UriResolveError> {
    let mut sink = SliceSink::new(dst);
    resolve_reference(base, reference, &mut sink)?;
    Ok(sink.into_written())
}
#[doc = "Resolves an RFC 3986 §5.2 URI `reference` against an absolute `base` URI into a newly allocated `Vec<u8>`."]
#[cfg(feature = "alloc")]
#[inline]
pub fn resolve_reference_vec(base: &[u8], reference: &[u8]) -> Result<Vec<u8>, UriResolveError> {
    let mut out = Vec::with_capacity(base.len().saturating_add(reference.len()));
    resolve_reference(base, reference, &mut out)?;
    Ok(out)
}
#[inline(always)]
const fn is_query_ctl(b: u8) -> bool {
    b < 0x20 || b == 0x7F
}
#[inline]
fn write_query_entry<S: ByteSink + ?Sized>(sep: Option<u8>, key: &[u8], value: Option<&[u8]>, out: &mut S) -> Result<usize, UriBuildError> {
    let k_bad = find_first_encode_unsafe(key, EncodeSet::Unreserved);
    let v_bad = match value {
        Some(v) => find_first_encode_unsafe(v, EncodeSet::Unreserved),
        None => None,
    };
    if k_bad.is_none() && v_bad.is_none() {
        let total = usize::from(sep.is_some()) + key.len() + value.map_or(0, |v| 1 + v.len());
        if total <= 128 {
            let (mut buf, mut pos) = ([0u8; 128], 0usize);
            if let Some(s) = sep {
                buf[pos] = s;
                pos += 1;
            }
            buf[pos..pos + key.len()].copy_from_slice(key);
            pos += key.len();
            if let Some(v) = value {
                buf[pos] = b'=';
                pos += 1;
                buf[pos..pos + v.len()].copy_from_slice(v);
                pos += v.len();
            }
            out.try_extend_from_slice(&buf[..pos])?;
            return Ok(pos);
        }
    }
    write_atomic(out, |o| {
        if let Some(s) = sep {
            o.try_push(s)?;
        }
        match k_bad {
            None => o.try_extend_from_slice(key)?,
            Some(first) => crate::sink::write_percent_encoded_from(key, first, o, is_query_ctl, |b| is_encode_safe(b, EncodeSet::Unreserved), UriBuildError::InvalidControlByte)?,
        }
        if let Some(v) = value {
            o.try_push(b'=')?;
            match v_bad {
                None => o.try_extend_from_slice(v)?,
                Some(first) => crate::sink::write_percent_encoded_from(v, first, o, is_query_ctl, |b| is_encode_safe(b, EncodeSet::Unreserved), UriBuildError::InvalidControlByte)?,
            }
        }
        Ok(())
    })
}
#[doc = "Transactionally percent-encodes a single URI query key or value into `out` using RFC 3986 `unreserved` bytes verbatim and uppercase `%XX` for all other non-control bytes.\n\nRejects CR, LF, NUL, and all ASCII control bytes (`< 0x20` or `0x7F`) with [`UriBuildError::InvalidControlByte`] to prevent request-line or header injection."]
#[inline]
pub fn encode_query_component<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<usize, UriBuildError> {
    match find_first_encode_unsafe(input, EncodeSet::Unreserved) {
        None => {
            out.try_extend_from_slice(input)?;
            Ok(input.len())
        }
        Some(first) => {
            if out.is_unbounded() {
                out.reserve(input.len().saturating_add(16));
            }
            write_atomic(out, |o| crate::sink::write_percent_encoded_from(input, first, o, is_query_ctl, |b| is_encode_safe(b, EncodeSet::Unreserved), UriBuildError::InvalidControlByte))
        }
    }
}
#[doc = "Transactionally encodes `(key, value)` pairs as an `&`-delimited RFC 3986 query string (`k1=v1&k2=v2`) into `out`.\n\nRejects CR, LF, NUL, and all ASCII control bytes (`< 0x20` or `0x7F`) in any key or value with [`UriBuildError::InvalidControlByte`]."]
#[inline]
pub fn encode_query_pairs<S: ByteSink + ?Sized>(pairs: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, UriBuildError> {
    if pairs.is_empty() {
        return Ok(0);
    }
    if out.is_unbounded() {
        let est: usize = pairs.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
        out.reserve(est);
    }
    write_atomic(out, |o| {
        let (mut buf, mut pos) = ([0u8; 128], 0usize);
        for (idx, &(k, v)) in pairs.iter().enumerate() {
            let k_bad = find_first_encode_unsafe(k, EncodeSet::Unreserved);
            let v_bad = find_first_encode_unsafe(v, EncodeSet::Unreserved);
            let pair_len = usize::from(idx > 0) + k.len() + 1 + v.len();
            if k_bad.is_none() && v_bad.is_none() && pair_len <= buf.len() {
                if pos + pair_len > buf.len() {
                    o.try_extend_from_slice(&buf[..pos])?;
                    pos = 0;
                }
                if idx > 0 {
                    buf[pos] = b'&';
                    pos += 1;
                }
                buf[pos..pos + k.len()].copy_from_slice(k);
                pos += k.len();
                buf[pos] = b'=';
                pos += 1;
                buf[pos..pos + v.len()].copy_from_slice(v);
                pos += v.len();
            } else {
                if pos > 0 {
                    o.try_extend_from_slice(&buf[..pos])?;
                    pos = 0;
                }
                if idx > 0 {
                    o.try_push(b'&')?;
                }
                match k_bad {
                    None => o.try_extend_from_slice(k)?,
                    Some(first) => crate::sink::write_percent_encoded_from(k, first, o, is_query_ctl, |b| is_encode_safe(b, EncodeSet::Unreserved), UriBuildError::InvalidControlByte)?,
                }
                o.try_push(b'=')?;
                match v_bad {
                    None => o.try_extend_from_slice(v)?,
                    Some(first) => crate::sink::write_percent_encoded_from(v, first, o, is_query_ctl, |b| is_encode_safe(b, EncodeSet::Unreserved), UriBuildError::InvalidControlByte)?,
                }
            }
        }
        if pos > 0 {
            o.try_extend_from_slice(&buf[..pos])?;
        }
        Ok(())
    })
}
#[doc = "Canonical zero-allocation streaming RFC 3986 query string encoder writing directly into any [`ByteSink`].\n\nRejects CR, LF, NUL, and all ASCII control bytes (`< 0x20` or `0x7F`) atomically on every appended parameter. Prefer this type for streaming sink encoding; see `QueryStringBuilder` (requires `alloc`) for owned `String` construction."]
pub struct QueryEncoder<'a, S: ByteSink + ?Sized> {
    out: &'a mut S,
    has_pair: bool,
    first_sep: u8,
    written: usize,
}
impl<'a, S: ByteSink + ?Sized> QueryEncoder<'a, S> {
    #[doc = "Creates a new [`QueryEncoder`] writing into `out`."]
    #[inline]
    pub fn new(out: &'a mut S) -> Self {
        Self { out, has_pair: false, first_sep: 0, written: 0 }
    }
    #[doc(hidden)]
    #[inline]
    pub fn _with_leading_question_mark(out: &'a mut S) -> Self {
        Self { out, has_pair: false, first_sep: b'?', written: 0 }
    }
    #[inline]
    fn push_entry(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<&mut Self, UriBuildError> {
        let sep = if self.has_pair {
            Some(b'&')
        } else if self.first_sep != 0 {
            Some(self.first_sep)
        } else {
            None
        };
        let n = write_query_entry(sep, key, value, self.out)?;
        self.has_pair = true;
        self.written += n;
        Ok(self)
    }
    #[doc = "Transactionally appends a percent-encoded `key=value` parameter (preceded by `&` if not the first parameter)."]
    #[inline]
    pub fn pair(&mut self, key: &[u8], value: &[u8]) -> Result<&mut Self, UriBuildError> {
        self.push_entry(key, Some(value))
    }
    #[doc = "Transactionally appends a percent-encoded value-less flag parameter `key` (preceded by `&` if not the first parameter)."]
    #[inline]
    pub fn flag(&mut self, key: &[u8]) -> Result<&mut Self, UriBuildError> {
        self.push_entry(key, None)
    }
    #[doc = "Returns the total number of bytes written by this encoder so far."]
    #[inline(always)]
    pub const fn bytes_written(&self) -> usize {
        self.written
    }
}
#[cfg(feature = "alloc")]
struct AsciiStringSink<'a>(&'a mut String);
#[cfg(feature = "alloc")]
impl ByteSink for AsciiStringSink<'_> {
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.0.push(byte as char);
        Ok(())
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        if let Ok(s) = core::str::from_utf8(bytes) {
            self.0.push_str(s);
        } else {
            self.0.reserve(bytes.len());
            for &b in bytes {
                self.0.push(b as char);
            }
        }
        Ok(())
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.0.len()
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        true
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.0.reserve(additional);
    }
}
#[cfg(feature = "alloc")]
#[doc = "Owned, injection-safe RFC 3986 query string builder producing a validated ASCII `String` or `&[u8]` suitable for [`UriBuilder::query`].\n\nRejects CR, LF, NUL, and all ASCII control bytes (`< 0x20` or `0x7F`) atomically without mutating the buffer on error."]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct QueryBuilder {
    buf: String,
    has_pair: bool,
}
#[cfg(feature = "alloc")]
impl QueryBuilder {
    #[doc = "Creates an empty [`QueryBuilder`] without allocating."]
    #[inline]
    pub const fn new() -> Self {
        Self { buf: String::new(), has_pair: false }
    }
    #[doc = "Creates an empty [`QueryBuilder`] pre-allocated for at least `capacity` bytes."]
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self { buf: String::with_capacity(capacity), has_pair: false }
    }
    #[inline]
    fn push_entry(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<&mut Self, UriBuildError> {
        let mut sink = AsciiStringSink(&mut self.buf);
        write_query_entry(self.has_pair.then_some(b'&'), key, value, &mut sink)?;
        self.has_pair = true;
        Ok(self)
    }
    #[doc = "Transactionally appends a percent-encoded `key=value` parameter."]
    #[inline]
    pub fn pair(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Result<&mut Self, UriBuildError> {
        self.push_entry(key.as_ref(), Some(value.as_ref()))
    }
    #[doc = "Fluent builder variant of [`Self::pair`]."]
    #[inline]
    pub fn append_pair(mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Result<Self, UriBuildError> {
        self.pair(key, value)?;
        Ok(self)
    }
    #[doc = "Transactionally appends a percent-encoded value-less flag parameter `key`."]
    #[inline]
    pub fn flag(&mut self, key: impl AsRef<[u8]>) -> Result<&mut Self, UriBuildError> {
        self.push_entry(key.as_ref(), None)
    }
    #[doc = "Fluent builder variant of [`Self::flag`]."]
    #[inline]
    pub fn append_flag(mut self, key: impl AsRef<[u8]>) -> Result<Self, UriBuildError> {
        self.flag(key)?;
        Ok(self)
    }
    #[doc = "Returns the encoded query bytes (without leading `?`)."]
    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.as_bytes()
    }
    #[doc = "Returns the encoded query string (without leading `?`)."]
    #[inline(always)]
    pub fn as_str(&self) -> &str {
        self.buf.as_str()
    }
    #[doc = "Returns the encoded byte length."]
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    #[doc = "Returns `true` if no parameters have been appended."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    #[doc = "Clears all appended parameters while retaining allocated capacity."]
    #[inline]
    pub fn clear(&mut self) {
        self.buf.clear();
        self.has_pair = false;
    }
    #[doc = "Writes the encoded query bytes into `out`."]
    #[inline]
    pub fn write_into<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, UriBuildError> {
        out.try_extend_from_slice(self.buf.as_bytes())?;
        Ok(self.buf.len())
    }
    #[doc = "Consumes this builder and returns the encoded `String` (without leading `?`)."]
    #[inline(always)]
    pub fn into_string(self) -> String {
        self.buf
    }
    #[doc = "Consumes this builder and returns the encoded `Vec<u8>` (without leading `?`)."]
    #[inline(always)]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf.into_bytes()
    }
}
#[cfg(feature = "alloc")]
impl core::fmt::Display for QueryBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.buf)
    }
}
