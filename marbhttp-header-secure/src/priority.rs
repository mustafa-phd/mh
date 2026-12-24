//! RFC 9218 §4 HTTP Extensible Priority parser and encoder.

use crate::{compact_items, doc_struct, impl_default, ByteSink, SinkOverflow, TE_TOKEN_CHARS};

doc_struct! {
    /// Canonical RFC 9218 §4 HTTP Extensible Priority parameters (`u` urgency `0..=7`, `i` incremental delivery).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ExtensiblePriority {
        urgency: u8 => "Urgency level (`0` = highest, `7` = lowest, default `3`).";
        incremental: bool => "Whether response bytes can be processed incrementally (default `false`).";
    }
}
impl_default!(ExtensiblePriority => Self::DEFAULT);

compact_items! {
    enum SfVal { Int(i64), Bool(bool), Other }

    #[inline(always)] fn sf_skip_sp(s: &[u8], i: &mut usize) { while *i < s.len() && s[*i] == b' ' { *i += 1; } }
    #[inline(always)] fn sf_skip_ows(s: &[u8], i: &mut usize) { while *i < s.len() && matches!(s[*i], b' ' | b'\t') { *i += 1; } }

    fn sf_parse_key<'a>(s: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
        let start = *i;
        let &b0 = s.get(start)?;
        if !(b0.is_ascii_lowercase() || b0 == b'*') { return None; }
        *i += 1;
        while let Some(&b) = s.get(*i) {
            if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*') { *i += 1; } else { break; }
        }
        Some(&s[start..*i])
    }

    fn sf_parse_int_or_dec(s: &[u8], i: &mut usize, allow_dec: bool) -> Option<SfVal> {
        let neg = s.get(*i) == Some(&b'-');
        if neg { *i += 1; }
        let (mut val, mut int_digits) = (0i64, 0u8);
        while let Some(&b) = s.get(*i) {
            let d = b.wrapping_sub(b'0');
            if d > 9 { break; }
            int_digits += 1;
            if int_digits > 15 { return None; }
            (val, *i) = (val * 10 + d as i64, *i + 1);
        }
        if int_digits == 0 { return None; }
        if s.get(*i) == Some(&b'.') {
            if !allow_dec || int_digits > 12 { return None; }
            *i += 1;
            let mut frac = 0u8;
            while let Some(&b) = s.get(*i) {
                if !b.is_ascii_digit() { break; }
                frac += 1;
                if frac > 3 { return None; }
                *i += 1;
            }
            return (frac > 0).then_some(SfVal::Other);
        }
        Some(SfVal::Int(if neg { -val } else { val }))
    }

    fn sf_parse_bare_item(s: &[u8], i: &mut usize) -> Option<SfVal> {
        match *s.get(*i)? {
            b'-' | b'0'..=b'9' => sf_parse_int_or_dec(s, i, true),
            b'?' => {
                *i += 1;
                let res = match *s.get(*i)? { b'0' => SfVal::Bool(false), b'1' => SfVal::Bool(true), _ => return None };
                *i += 1;
                Some(res)
            }
            b'"' => {
                *i += 1;
                while let Some(&c) = s.get(*i) {
                    if c == b'\\' { *i += 1; if !matches!(s.get(*i), Some(b'"' | b'\\')) { return None; } *i += 1; }
                    else if c == b'"' { *i += 1; return Some(SfVal::Other); }
                    else if !(0x20..=0x7e).contains(&c) { return None; }
                    else { *i += 1; }
                }
                None
            }
            b':' => {
                *i += 1;
                while let Some(&c) = s.get(*i) {
                    if c == b':' { *i += 1; return Some(SfVal::Other); }
                    if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')) { return None; }
                    *i += 1;
                }
                None
            }
            b'@' => { *i += 1; sf_parse_int_or_dec(s, i, false)?; Some(SfVal::Other) }
            b'%' => {
                *i += 1;
                if s.get(*i) != Some(&b'"') { return None; }
                *i += 1;
                while let Some(&c) = s.get(*i) {
                    if c == b'"' { *i += 1; return Some(SfVal::Other); }
                    if c == b'%' {
                        if !s.get(*i + 1..*i + 3)?.iter().all(|&x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) { return None; }
                        *i += 3;
                    } else if !(0x20..=0x7e).contains(&c) { return None; }
                    else { *i += 1; }
                }
                None
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'*' => {
                *i += 1;
                while let Some(&c) = s.get(*i) { if TE_TOKEN_CHARS[c as usize] || matches!(c, b':' | b'/') { *i += 1; } else { break; } }
                Some(SfVal::Other)
            }
            _ => None,
        }
    }

    #[cold] #[inline(never)]
    fn sf_parse_params(s: &[u8], i: &mut usize) -> Option<()> {
        while s.get(*i) == Some(&b';') {
            *i += 1;
            sf_skip_sp(s, i);
            sf_parse_key(s, i)?;
            if s.get(*i) == Some(&b'=') { *i += 1; sf_parse_bare_item(s, i)?; }
        }
        Some(())
    }

    #[cold] #[inline(never)]
    fn sf_parse_inner_list(s: &[u8], i: &mut usize) -> Option<()> {
        *i += 1;
        sf_skip_sp(s, i);
        while s.get(*i) != Some(&b')') {
            sf_parse_bare_item(s, i)?;
            if s.get(*i) == Some(&b';') { sf_parse_params(s, i)?; }
            let mut sp = false;
            while s.get(*i) == Some(&b' ') { (*i, sp) = (*i + 1, true); }
            if s.get(*i) == Some(&b')') { break; }
            if !sp { return None; }
        }
        *i += 1;
        if s.get(*i) == Some(&b';') { sf_parse_params(s, i)?; }
        Some(())
    }

    impl ExtensiblePriority {
        /// Default RFC 9218 priority (`urgency = 3`, `incremental = false`).
        pub const DEFAULT: Self = Self { urgency: 3, incremental: false };

        /// Creates a validated [`ExtensiblePriority`], clamping `urgency` to `0..=7`.
        #[inline(always)] pub const fn new(urgency: u8, incremental: bool) -> Self { Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental } }

        #[cold] #[inline(never)]
        fn parse_into_slow(&mut self, input: &[u8]) -> Option<()> {
            let mut i = 0usize;
            sf_skip_ows(input, &mut i);
            if i == input.len() { return Some(()); }
            loop {
                let key = sf_parse_key(input, &mut i)?;
                let val = if input.get(i) == Some(&b'=') {
                    i += 1;
                    if input.get(i) == Some(&b'(') { sf_parse_inner_list(input, &mut i)?; SfVal::Other }
                    else {
                        let v = sf_parse_bare_item(input, &mut i)?;
                        if input.get(i) == Some(&b';') { sf_parse_params(input, &mut i)?; }
                        v
                    }
                } else {
                    if input.get(i) == Some(&b';') { sf_parse_params(input, &mut i)?; }
                    SfVal::Bool(true)
                };
                if key == b"u" { self.urgency = match val { SfVal::Int(n) if (0..=7).contains(&n) => n as u8, _ => Self::DEFAULT.urgency }; }
                else if key == b"i" { self.incremental = match val { SfVal::Bool(b) => b, _ => Self::DEFAULT.incremental }; }
                sf_skip_ows(input, &mut i);
                if i == input.len() { return Some(()); }
                if input[i] != b',' { return None; }
                i += 1;
                sf_skip_ows(input, &mut i);
                if i == input.len() { return None; }
            }
        }

        #[inline(always)]
        fn parse_into(&mut self, input: &[u8]) -> Option<()> {
            match input {
                [] => Some(()),
                [b'i'] => { self.incremental = true; Some(()) }
                [b'u', b'=', d @ b'0'..=b'7'] => { self.urgency = d - b'0'; Some(()) }
                [b'u', b'=', d @ b'0'..=b'7', b',', b' ', b'i'] | [b'u', b'=', d @ b'0'..=b'7', b',', b'i']
                | [b'i', b',', b' ', b'u', b'=', d @ b'0'..=b'7'] | [b'i', b',', b'u', b'=', d @ b'0'..=b'7'] => {
                    (self.urgency, self.incremental) = (d - b'0', true);
                    Some(())
                }
                [b'i', b'=', b'?', b @ (b'0' | b'1')] => { self.incremental = *b == b'1'; Some(()) }
                [b'u', b'=', d @ b'0'..=b'7', b',', b' ', b'i', b'=', b'?', b @ (b'0' | b'1')] => {
                    (self.urgency, self.incremental) = (d - b'0', *b == b'1');
                    Some(())
                }
                _ => self.parse_into_slow(input),
            }
        }

        /// Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload) in a single O(n) pass.
        #[inline] pub fn parse(input: &[u8]) -> Option<Self> { let mut out = Self::DEFAULT; out.parse_into(input)?; Some(out) }
        /// Parses multiple `Priority` header field values in order per RFC 9110 §5.3 / RFC 9651 §4.2.
        #[inline] pub fn parse_headers<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Option<Self> { let mut out = Self::DEFAULT; for v in values { out.parse_into(v)?; } Some(out) }
        /// Parses multiple `Priority` header field values in order, falling back to [`Self::DEFAULT`] if any value is malformed.
        #[inline] pub fn parse_headers_or_default<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Self { Self::parse_headers(values).unwrap_or_default() }
        /// Alias for [`Self::parse`] matching HTTP/2 `StreamPriority::try_parse`.
        #[inline] pub fn try_parse(input: &[u8]) -> Option<Self> { Self::parse(input) }
        /// Parses an RFC 9218 §4 priority value, falling back to [`Self::DEFAULT`] if `input` is malformed.
        #[inline] pub fn parse_or_default(input: &[u8]) -> Self { Self::parse(input).unwrap_or_default() }
        /// Serializes this [`ExtensiblePriority`] into RFC 9218 Structured Fields wire bytes in `out` (omitting defaults).
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> {
            let (u, mut buf) = (self.urgency.min(7), [0u8; 6]);
            let len = match (u != Self::DEFAULT.urgency, self.incremental) {
                (false, false) => 0,
                (true, false) => { buf[..3].copy_from_slice(&[b'u', b'=', b'0' + u]); 3 }
                (false, true) => { buf[0] = b'i'; 1 }
                (true, true) => { buf[..6].copy_from_slice(&[b'u', b'=', b'0' + u, b',', b' ', b'i']); 6 }
            };
            if len > 0 { out.try_extend_from_slice(&buf[..len])?; }
            Ok(len)
        }
    }
}
