//! RFC 9218 Extensible Priority and RFC 9651 Structured Fields Dictionary parser.

use crate::headers::TE_TOKEN_CHARS;
use crate::sink::{ByteSink, SinkOverflow};

/// Canonical RFC 9218 §4 HTTP Extensible Priority parameters (`u` urgency `0..=7`, `i` incremental delivery).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExtensiblePriority {
    /// Urgency level (`0` = highest, `7` = lowest, default `3`).
    pub urgency: u8,
    /// Whether response bytes can be processed incrementally (default `false`).
    pub incremental: bool,
}

impl Default for ExtensiblePriority {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

enum SfVal {
    Int(i64),
    Bool(bool),
    Other,
}

#[inline(always)]
fn sf_skip_sp(s: &[u8], i: &mut usize) {
    while *i < s.len() && s[*i] == b' ' {
        *i += 1;
    }
}

#[inline(always)]
fn sf_skip_ows(s: &[u8], i: &mut usize) {
    while *i < s.len() && matches!(s[*i], b' ' | b'\t') {
        *i += 1;
    }
}

fn sf_parse_key<'a>(s: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    let start = *i;
    let &b0 = s.get(start)?;
    if !(b0.is_ascii_lowercase() || b0 == b'*') {
        return None;
    }
    *i += 1;
    while let Some(&b) = s.get(*i) {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*') {
            *i += 1;
        } else {
            break;
        }
    }
    Some(&s[start..*i])
}

fn sf_parse_int_or_dec(s: &[u8], i: &mut usize, allow_dec: bool) -> Option<SfVal> {
    let neg = s.get(*i) == Some(&b'-');
    if neg {
        *i += 1;
    }
    let mut val = 0i64;
    let mut int_digits = 0u8;
    while let Some(&b) = s.get(*i) {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            break;
        }
        int_digits += 1;
        if int_digits > 15 {
            return None;
        }
        val = val * 10 + d as i64;
        *i += 1;
    }
    if int_digits == 0 {
        return None;
    }
    if s.get(*i) == Some(&b'.') {
        if !allow_dec || int_digits > 12 {
            return None;
        }
        *i += 1;
        let mut frac = 0u8;
        while let Some(&b) = s.get(*i) {
            if !b.is_ascii_digit() {
                break;
            }
            frac += 1;
            if frac > 3 {
                return None;
            }
            *i += 1;
        }
        if frac == 0 {
            return None;
        }
        return Some(SfVal::Other);
    }
    Some(SfVal::Int(if neg { -val } else { val }))
}

fn sf_parse_bare_item(s: &[u8], i: &mut usize) -> Option<SfVal> {
    let &b = s.get(*i)?;
    match b {
        b'-' | b'0'..=b'9' => sf_parse_int_or_dec(s, i, true),
        b'?' => {
            *i += 1;
            let res = match *s.get(*i)? {
                b'0' => SfVal::Bool(false),
                b'1' => SfVal::Bool(true),
                _ => return None,
            };
            *i += 1;
            Some(res)
        }
        b'"' => {
            *i += 1;
            while let Some(&c) = s.get(*i) {
                if c == b'\\' {
                    *i += 1;
                    if !matches!(s.get(*i), Some(b'"' | b'\\')) {
                        return None;
                    }
                    *i += 1;
                } else if c == b'"' {
                    *i += 1;
                    return Some(SfVal::Other);
                } else if !(0x20..=0x7e).contains(&c) {
                    return None;
                } else {
                    *i += 1;
                }
            }
            None
        }
        b':' => {
            *i += 1;
            while let Some(&c) = s.get(*i) {
                if c == b':' {
                    *i += 1;
                    return Some(SfVal::Other);
                }
                if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')) {
                    return None;
                }
                *i += 1;
            }
            None
        }
        b'@' => {
            *i += 1;
            sf_parse_int_or_dec(s, i, false)?;
            Some(SfVal::Other)
        }
        b'%' => {
            *i += 1;
            if s.get(*i) != Some(&b'"') {
                return None;
            }
            *i += 1;
            while let Some(&c) = s.get(*i) {
                if c == b'"' {
                    *i += 1;
                    return Some(SfVal::Other);
                }
                if c == b'%' {
                    let h = s.get(*i + 1..*i + 3)?;
                    if !h.iter().all(|&x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) {
                        return None;
                    }
                    *i += 3;
                } else if !(0x20..=0x7e).contains(&c) {
                    return None;
                } else {
                    *i += 1;
                }
            }
            None
        }
        b'A'..=b'Z' | b'a'..=b'z' | b'*' => {
            *i += 1;
            while let Some(&c) = s.get(*i) {
                if TE_TOKEN_CHARS[c as usize] || matches!(c, b':' | b'/') {
                    *i += 1;
                } else {
                    break;
                }
            }
            Some(SfVal::Other)
        }
        _ => None,
    }
}

fn sf_parse_params(s: &[u8], i: &mut usize) -> Option<()> {
    while s.get(*i) == Some(&b';') {
        *i += 1;
        sf_skip_sp(s, i);
        sf_parse_key(s, i)?;
        if s.get(*i) == Some(&b'=') {
            *i += 1;
            sf_parse_bare_item(s, i)?;
        }
    }
    Some(())
}

fn sf_parse_inner_list(s: &[u8], i: &mut usize) -> Option<()> {
    *i += 1;
    sf_skip_sp(s, i);
    while s.get(*i) != Some(&b')') {
        sf_parse_bare_item(s, i)?;
        sf_parse_params(s, i)?;
        let mut sp = false;
        while s.get(*i) == Some(&b' ') {
            *i += 1;
            sp = true;
        }
        if s.get(*i) == Some(&b')') {
            break;
        }
        if !sp {
            return None;
        }
    }
    *i += 1;
    sf_parse_params(s, i)
}

impl ExtensiblePriority {
    /// Default RFC 9218 priority (`urgency = 3`, `incremental = false`).
    pub const DEFAULT: Self = Self { urgency: 3, incremental: false };

    /// Creates a validated [`ExtensiblePriority`], clamping `urgency` to `0..=7`.
    #[inline(always)]
    pub const fn new(urgency: u8, incremental: bool) -> Self {
        Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental }
    }

    /// Parses an RFC 9218 §4 / RFC 9651 §4.2.2 Structured Fields Dictionary into `self` in a single O(n) pass.
    fn parse_into(&mut self, input: &[u8]) -> Option<()> {
        let mut i = 0usize;
        sf_skip_ows(input, &mut i);
        if i == input.len() {
            return Some(());
        }
        loop {
            let key = sf_parse_key(input, &mut i)?;
            let val = if input.get(i) == Some(&b'=') {
                i += 1;
                if input.get(i) == Some(&b'(') {
                    sf_parse_inner_list(input, &mut i)?;
                    SfVal::Other
                } else {
                    let v = sf_parse_bare_item(input, &mut i)?;
                    sf_parse_params(input, &mut i)?;
                    v
                }
            } else {
                sf_parse_params(input, &mut i)?;
                SfVal::Bool(true)
            };
            if key == b"u" {
                self.urgency = match val {
                    SfVal::Int(n) if (0..=7).contains(&n) => n as u8,
                    _ => Self::DEFAULT.urgency,
                };
            } else if key == b"i" {
                self.incremental = match val {
                    SfVal::Bool(b) => b,
                    _ => Self::DEFAULT.incremental,
                };
            }
            sf_skip_ows(input, &mut i);
            if i == input.len() {
                return Some(());
            }
            if input[i] != b',' {
                return None;
            }
            i += 1;
            sf_skip_ows(input, &mut i);
            if i == input.len() {
                return None;
            }
        }
    }

    /// Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload) in a single O(n) pass.
    ///
    /// Returns `None` if `input` violates RFC 9651 §4.2.2 Structured Field Dictionary syntax.
    /// Unknown dictionary members, parameters, or out-of-range values are ignored per RFC 9218 §4,
    /// while later duplicate keys overwrite earlier ones (resetting to defaults if invalid).
    #[inline]
    pub fn parse(input: &[u8]) -> Option<Self> {
        let mut out = Self::DEFAULT;
        out.parse_into(input)?;
        Some(out)
    }

    /// Parses multiple `Priority` header field values in order per RFC 9110 §5.3 / RFC 9651 §4.2.
    ///
    /// Returns `None` if any header value violates RFC 9651 Dictionary syntax.
    #[inline]
    pub fn parse_headers<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Option<Self> {
        let mut out = Self::DEFAULT;
        for v in values {
            out.parse_into(v)?;
        }
        Some(out)
    }

    /// Parses multiple `Priority` header field values in order, falling back to [`Self::DEFAULT`] if any value is malformed.
    #[inline]
    pub fn parse_headers_or_default<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Self {
        Self::parse_headers(values).unwrap_or_default()
    }

    /// Alias for [`Self::parse`] matching HTTP/2 `StreamPriority::try_parse`.
    #[inline]
    pub fn try_parse(input: &[u8]) -> Option<Self> {
        Self::parse(input)
    }

    /// Parses an RFC 9218 §4 priority value, falling back to [`Self::DEFAULT`] if `input` is malformed.
    #[inline]
    pub fn parse_or_default(input: &[u8]) -> Self {
        Self::parse(input).unwrap_or_default()
    }

    /// Serializes this [`ExtensiblePriority`] into RFC 9218 Structured Fields wire bytes in `out`.
    ///
    /// Omits default fields (`u=3`, `i=?0`) so the default priority encodes as 0 bytes.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> {
        let u = self.urgency.min(7);
        let mut buf = [0u8; 6];
        let len = match (u != Self::DEFAULT.urgency, self.incremental) {
            (false, false) => 0,
            (true, false) => {
                buf[..3].copy_from_slice(&[b'u', b'=', b'0' + u]);
                3
            }
            (false, true) => {
                buf[0] = b'i';
                1
            }
            (true, true) => {
                buf[..6].copy_from_slice(&[b'u', b'=', b'0' + u, b',', b' ', b'i']);
                6
            }
        };
        if len > 0 {
            out.try_extend_from_slice(&buf[..len])?;
        }
        Ok(len)
    }
}
