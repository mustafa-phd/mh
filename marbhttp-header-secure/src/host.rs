//! RFC 3986 Host, IPv4, IPv6, and Authority port validation.

use crate::headers::{_swar, load16, parse_cl_le19, read_le_u64, swar_out8, HEX_LUT};
use crate::uri::HostKind;

const HOST_FAST: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = match i as u8 {
            b'.' => 2,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' => 1,
            _ => 0,
        };
        i += 1;
    }
    t
};

#[inline(always)]
const fn is_unres(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
    )
}

#[inline(always)]
const fn swar_bad_host8(w: u64) -> u64 {
    (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & swar_out8(w, b'-', b'.'))) & 0x8080_8080_8080_8080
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
pub(crate) fn byte_mask_16(c: &[u8; 16], target: u8) -> u16 {
    const PACK: u64 = 0x0002_0408_1020_4081;
    let m0 = _swar::word_has_mask(read_le_u64(c, 0), target);
    let m1 = _swar::word_has_mask(read_le_u64(c, 8), target);
    ((m0.wrapping_mul(PACK) >> 56) as u16) | (((m1.wrapping_mul(PACK) >> 56) as u16) << 8)
}

#[inline]
pub(crate) fn parse_port_opt(p: &[u8]) -> Option<Option<u16>> {
    if p.is_empty() {
        return Some(None);
    }
    (p.len() <= 5).then(|| parse_cl_le19(p).filter(|&n| n <= 65_535).map(|n| Some(n as u16))).flatten()
}

#[inline(always)]
fn hex2_non_ctl(s: &[u8], i: usize) -> bool {
    s.get(i + 1..i + 3).is_some_and(|x| {
        let hi = HEX_LUT[x[0] as usize];
        let lo = HEX_LUT[x[1] as usize];
        (hi | lo) != 0xFF && {
            let v = (hi << 4) | lo;
            v >= 0x20 && v != 0x7f
        }
    })
}

#[inline(always)]
fn parse_v4_oct(s: &[u8], i: usize) -> Option<usize> {
    let l = s.len();
    if i >= l {
        return None;
    }
    let d0 = s[i].wrapping_sub(b'0');
    if d0 > 9 {
        return None;
    }
    let j = i + 1;
    if d0 == 0 || j >= l || s[j] == b'.' {
        return Some(j);
    }
    let d1 = s[j].wrapping_sub(b'0');
    if d1 > 9 {
        return None;
    }
    let k = j + 1;
    if k >= l || s[k] == b'.' {
        return Some(k);
    }
    let d2 = s[k].wrapping_sub(b'0');
    if d2 > 9 || (d0 as u32) * 100 + (d1 as u32) * 10 + (d2 as u32) > 255 {
        return None;
    }
    Some(k + 1)
}

#[inline(always)]
fn fast_canonical_ipv4(s: &[u8]) -> bool {
    let l = s.len();
    if !(7..=15).contains(&l) {
        return false;
    }
    let Some(i) = parse_v4_oct(s, 0) else {
        return false;
    };
    if i >= l || s[i] != b'.' {
        return false;
    }
    let Some(i) = parse_v4_oct(s, i + 1) else {
        return false;
    };
    if i >= l || s[i] != b'.' {
        return false;
    }
    let Some(i) = parse_v4_oct(s, i + 1) else {
        return false;
    };
    if i >= l || s[i] != b'.' {
        return false;
    }
    parse_v4_oct(s, i + 1) == Some(l)
}

#[inline]
fn ipv6_valid(s: &[u8]) -> bool {
    let l = s.len();
    if !(2..=45).contains(&l) {
        return false;
    }
    let (mut i, mut groups, mut seen_dc) = (0usize, 0u8, false);
    if s[0] == b':' {
        if s[1] != b':' {
            return false;
        }
        seen_dc = true;
        i = 2;
        if i == l {
            return true;
        }
    }
    while i < l {
        let seg = i;
        let mut digits = 0u8;
        while i < l && digits < 4 && HEX_LUT[s[i] as usize] != 0xFF {
            i += 1;
            digits += 1;
        }
        if i == l {
            if digits == 0 || groups >= 8 {
                return false;
            }
            groups += 1;
            break;
        }
        let b = s[i];
        if b == b':' {
            if digits == 0 || groups >= 8 {
                return false;
            }
            groups += 1;
            i += 1;
            if i == l {
                return false;
            }
            if s[i] == b':' {
                if seen_dc {
                    return false;
                }
                seen_dc = true;
                i += 1;
                if i == l {
                    break;
                }
            }
        } else if b == b'.' {
            if !fast_canonical_ipv4(&s[seg..]) {
                return false;
            }
            groups += 2;
            break;
        } else {
            return false;
        }
    }
    if seen_dc {
        groups < 8
    } else {
        groups == 8
    }
}

#[inline(always)]
fn find_rbracket_swar(v: &[u8]) -> Option<usize> {
    let mut i = 1usize;
    while i + 8 <= v.len() {
        let m = _swar::word_has_mask(read_le_u64(v, i), b']');
        if m != 0 {
            return Some(i + (m.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }
    while i < v.len() {
        if v[i] == b']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
pub(crate) fn parse_ipv6_authority(v: &[u8]) -> Option<(usize, Option<u16>, HostKind)> {
    let c = find_rbracket_swar(v).filter(|&c| c > 2)?;
    if !ipv6_valid(&v[1..c]) {
        return None;
    }
    let port = if c + 1 == v.len() {
        None
    } else if v[c + 1] == b':' {
        let p = &v[c + 2..];
        if p.is_empty() {
            None
        } else {
            if p.len() > 5 {
                return None;
            }
            let mut n = 0u32;
            for &ch in p {
                let d = ch.wrapping_sub(b'0');
                if d > 9 {
                    return None;
                }
                n = n * 10 + d as u32;
            }
            if n > 65_535 {
                return None;
            }
            Some(n as u16)
        }
    } else {
        return None;
    };
    Some((c + 1, port, HostKind::Ipv6))
}

#[cold]
#[inline(never)]
fn host_fast_long(s: &[u8]) -> bool {
    let sl = s.len();
    let (mut i, mut ph, mut ls, mut pe) = (0usize, 0u16, 0usize, 0usize);
    loop {
        let c = load16(s, i);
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

#[inline(always)]
fn host_fast_ok(v: &[u8]) -> bool {
    let s = v.strip_suffix(b".").unwrap_or(v);
    let sl = s.len();
    if sl == 0 || v.len() > 255 || s[0] == b'.' || s[sl - 1] == b'.' {
        return false;
    }
    let ls = if sl < 8 {
        let (mut pd, mut ls) = (false, 0);
        for (i, &b) in s.iter().enumerate() {
            let k = HOST_FAST[b as usize];
            if k == 0 || (k == 2 && pd) {
                return false;
            }
            pd = k == 2;
            if k == 2 {
                ls = i + 1;
            }
        }
        ls
    } else if sl <= 16 {
        let (w0, w1) = (read_le_u64(s, 0), read_le_u64(s, sl - 8));
        if (swar_bad_host8(w0) | swar_bad_host8(w1)) != 0 {
            return false;
        }
        let (d0, d1) = (_swar::word_has_mask(w0, b'.'), _swar::word_has_mask(w1, b'.'));
        if ((d0 & (d0 >> 8)) | (d1 & (d1 >> 8)) | if sl == 16 { (d0 >> 56) & d1 } else { 0 }) != 0 {
            return false;
        }
        if d1 != 0 {
            sl - (d1.leading_zeros() as usize >> 3)
        } else if d0 != 0 {
            8 - (d0.leading_zeros() as usize >> 3)
        } else {
            0
        }
    } else if sl <= 24 {
        let (w0, w1, w2) = (read_le_u64(s, 0), read_le_u64(s, 8), read_le_u64(s, sl - 8));
        if (swar_bad_host8(w0) | swar_bad_host8(w1) | swar_bad_host8(w2)) != 0 {
            return false;
        }
        let (d0, d1, d2) = (_swar::word_has_mask(w0, b'.'), _swar::word_has_mask(w1, b'.'), _swar::word_has_mask(w2, b'.'));
        if ((d0 & (d0 >> 8)) | (d1 & (d1 >> 8)) | (d2 & (d2 >> 8)) | ((d0 >> 56) & d1) | if sl == 24 { (d1 >> 56) & d2 } else { 0 }) != 0 {
            return false;
        }
        if d2 != 0 {
            sl - (d2.leading_zeros() as usize >> 3)
        } else if d1 != 0 {
            16 - (d1.leading_zeros() as usize >> 3)
        } else if d0 != 0 {
            8 - (d0.leading_zeros() as usize >> 3)
        } else {
            0
        }
    } else if sl <= 32 {
        let (c0, c1) = (load16(s, 0), load16(s, sl - 16));
        if (u128::from_ne_bytes(bad_host(c0)) | u128::from_ne_bytes(bad_host(c1))) != 0 {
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

#[inline(always)]
fn split_digit_end_port(value: &[u8]) -> Option<(&[u8], Option<u16>)> {
    let l = value.len();
    let (mut i, b, mut col) = (l - 1, l.saturating_sub(6), None);
    while i > b {
        i -= 1;
        let c = value[i];
        if c == b':' {
            col = Some(i);
            break;
        }
        if c.wrapping_sub(b'0') > 9 {
            break;
        }
    }
    match col {
        Some(0) => None,
        Some(c) => {
            let port = if l - (c + 1) == 5 {
                let p = (value[c + 1] - b'0') as u32 * 10_000 + (value[c + 2] - b'0') as u32 * 1_000 + (value[c + 3] - b'0') as u32 * 100 + (value[c + 4] - b'0') as u32 * 10 + (value[c + 5] - b'0') as u32;
                if p > 65_535 {
                    return None;
                }
                p as u16
            } else {
                let mut p = 0u32;
                for &ch in &value[c + 1..l] {
                    p = p * 10 + (ch - b'0') as u32;
                }
                p as u16
            };
            Some((&value[..c], Some(port)))
        }
        None => Some((value, None)),
    }
}

#[cold]
#[inline(never)]
pub(crate) fn validate_host_slow(hp_orig: &[u8]) -> Option<HostKind> {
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
            num = false;
            dec = false;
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

#[cold]
#[inline(never)]
fn host_valid_slow_bool(v: &[u8]) -> bool {
    host_valid_slow(v).is_some()
}

#[inline(always)]
fn split_host_fast(value: &[u8]) -> Result<(&[u8], Option<u16>, bool), bool> {
    let l = value.len();
    if l == 0 || l > 261 {
        return Err(false);
    }
    if value[0] == b'[' {
        return Err(true);
    }
    if value[l - 1].is_ascii_digit() {
        let Some((h, p)) = split_digit_end_port(value) else {
            return Err(false);
        };
        if h.len() > 255 {
            return Err(false);
        }
        let is_v4 = h[h.len() - 1].is_ascii_digit() && fast_canonical_ipv4(h);
        return Ok((h, p, is_v4));
    }
    if l > 255 && !(l == 256 && value[255] == b':') {
        return Err(false);
    }
    Ok((value, None, false))
}

#[inline(always)]
pub(crate) fn parse_host_parts(value: &[u8]) -> Option<(usize, Option<u16>, HostKind)> {
    match split_host_fast(value) {
        Ok((h, p, true)) => Some((h.len(), p, HostKind::Ipv4)),
        Ok((h, p, false)) if host_fast_ok(h) => Some((h.len(), p, HostKind::RegName)),
        Ok(_) => host_valid_slow(value),
        Err(true) => parse_ipv6_authority(value),
        Err(false) => None,
    }
}

/// Validates a non-bracketed host (without port) and returns its [`HostKind`].
#[inline]
pub(crate) fn classify_host_no_port(hp: &[u8]) -> Option<HostKind> {
    if hp.is_empty() || hp.len() > 255 {
        None
    } else if hp[hp.len() - 1].is_ascii_digit() && fast_canonical_ipv4(hp) {
        Some(HostKind::Ipv4)
    } else if host_fast_ok(hp) {
        Some(HostKind::RegName)
    } else {
        validate_host_slow(hp)
    }
}

/// Validates a `Host` value (`host[:port]` or `[IPv6][:port]`) per RFC 3986 §3.2.3
/// (empty port `host:` is accepted as `None`; `CONNECT` authority-form requires a non-empty port).
#[inline]
pub fn host_valid(value: &[u8]) -> bool {
    match split_host_fast(value) {
        Ok((_, _, true)) => true,
        Ok((h, _, false)) => host_fast_ok(h) || host_valid_slow_bool(value),
        Err(true) => parse_ipv6_authority(value).is_some(),
        Err(false) => false,
    }
}

/// Returns `true` when `auth` contains a non-empty numeric port (required for `CONNECT` authority-form).
#[inline]
pub(crate) fn has_non_empty_port(auth: &[u8]) -> bool {
    let tail = if auth.starts_with(b"[") {
        let Some(c) = auth.iter().position(|&b| b == b']') else {
            return false;
        };
        &auth[c + 1..]
    } else {
        auth
    };
    tail.iter().position(|&b| b == b':').is_some_and(|c| c + 1 < tail.len())
}
