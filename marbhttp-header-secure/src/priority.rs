//! RFC 9651 Structured Field Values (`sfv`) and RFC 9218 §4 HTTP Extensible Priority parser and encoder.
//!
//! # Examples
//! ```
//! use marbhttp_header_secure::{ExtensiblePriority, SliceSink};
//! let p = ExtensiblePriority::parse(b"u=1, i").unwrap();
//! let mut buf = [0u8; 16];
//! let mut sink = SliceSink::new(&mut buf);
//! p.encode(&mut sink).unwrap();
//! assert_eq!((p.urgency, p.incremental, sink.as_slice()), (1, true, b"u=1, i".as_slice()));
//! ```

use crate::{doc_struct, impl_default, ByteSink, SinkOverflow};

/// Zero-allocation RFC 9651 Structured Field Values parser and [`ByteSink`] serializer.
pub mod sfv {
    use crate::{
        _swar,
        auth::{b64_pad_len, b64_trailing_bits_ok},
        doc_enum, ensure, impl_error_display, read_le_u64, scan_all_16, scan_clean_quoted,
        sink::write_atomic,
        split_byte_swar, swar_bad_alnum8, swar_bad_vchar8, swar_out8, write_i64_sink, write_quoted_escaped, ByteSink, SinkOverflow, Utf8ByteStepper, CF_SFV_B64, CF_SFV_KEY, CF_SFV_TOKEN, CHAR_FLAGS,
    };

    const MAX_INT: i64 = 999_999_999_999_999;

    doc_enum! { /// Error returned when parsing or serializing an RFC 9651 Structured Field Value.
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum SfvError { InvalidSyntax => "Structured Field violated RFC 9651 syntax."; NumberOutOfRange => "Structured Field integer or decimal exceeded RFC 9651 range."; InvalidKey => "Structured Field key or parameter name was invalid."; InvalidValue => "Structured Field bare item value was invalid for serialization."; Overflow => "Destination [`ByteSink`] overflowed."; } }
    #[doc = "Zero-copy RFC 9651 §3.3 Bare Item."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum BareItem<'a> {
        #[doc = "RFC 9651 §3.3.1 Integer (`-999_999_999_999_999..=999_999_999_999_999`)."]
        Integer(i64),
        #[doc = "RFC 9651 §3.3.2 Decimal scaled by `1000` (thousandths, e.g. `1.5` => `1500`, `-0.25` => `-250`)."]
        Decimal(i64),
        #[doc = "RFC 9651 §3.3.3 String (borrowed raw bytes inside `\"...\"` when parsed; unescaped bytes when passed to [`encode_item`]/[`encode_list`]/[`encode_dict`])."]
        String(&'a [u8]),
        #[doc = "RFC 9651 §3.3.3 pre-escaped wire String bytes (emitted verbatim inside `\"...\"` without re-escaping)."]
        RawString(&'a [u8]),
        #[doc = "RFC 9651 §3.3.4 Token."]
        Token(&'a [u8]),
        #[doc = "RFC 9651 §3.3.5 Byte Sequence (borrowed base64 bytes inside `:...:`)."]
        ByteSequence(&'a [u8]),
        #[doc = "RFC 9651 §3.3.6 Boolean (`?0` / `?1`)."]
        Boolean(bool),
        #[doc = "RFC 9651 §3.3.7 Date (`@<integer>`)."]
        Date(i64),
        #[doc = "RFC 9651 §3.3.8 Display String (borrowed bytes inside `%\"...\"`)."]
        DisplayString(&'a [u8]),
    }
    const PARAMS_INLINE: usize = 4;
    const PARAMS_OVERFLOW: u8 = u8::MAX;
    const INNER_INLINE: usize = 8;
    #[derive(Clone, Copy, Debug)]
    struct ParamSpan {
        k_off: u16,
        k_len: u16,
        v_off: u16,
        v_len: u16,
    }
    impl ParamSpan {
        const EMPTY: Self = Self { k_off: 0, k_len: 0, v_off: 0, v_len: 0 };
    }
    #[derive(Clone, Copy, Debug)]
    struct InnerItemSpan {
        bare_off: u16,
        params_off: u16,
        params_len: u16,
    }
    impl InnerItemSpan {
        const EMPTY: Self = Self { bare_off: 0, params_off: 0, params_len: 0 };
    }
    #[doc = "Zero-copy RFC 9651 §3.1.2 Parameters slice (`;k=v;k2`) with compact bounded inline span index."]
    #[derive(Clone, Copy, Debug)]
    pub struct Params<'a> {
        raw: &'a [u8],
        entries: [ParamSpan; PARAMS_INLINE],
        len: u8,
    }
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(core::mem::size_of::<Params<'_>>() == 56);
    impl PartialEq for Params<'_> {
        #[inline(always)]
        fn eq(&self, other: &Self) -> bool {
            self.raw == other.raw
        }
    }
    impl Eq for Params<'_> {}
    impl core::hash::Hash for Params<'_> {
        #[inline(always)]
        fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
            self.raw.hash(state);
        }
    }
    #[doc = "Zero-copy iterator over validated [`Params`] `(key, BareItem)` entries."]
    #[derive(Clone, Debug)]
    pub struct ParamsIter<'a> {
        raw: &'a [u8],
        pos: usize,
    }
    #[doc = "Zero-copy RFC 9651 §3.3 Item (`bare` item plus [`Params`])."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct Item<'a> {
        #[doc = "Bare item value."]
        pub bare: BareItem<'a>,
        #[doc = "Associated parameters."]
        pub params: Params<'a>,
    }
    #[doc = "Zero-copy RFC 9651 §3.1.1 Inner List (`(item1 item2);params`) with bounded inline item spans."]
    #[derive(Clone, Copy, Debug)]
    pub struct InnerList<'a> {
        inner: &'a [u8],
        #[doc = "Parameters attached to the inner list."]
        pub params: Params<'a>,
        items: [InnerItemSpan; INNER_INLINE],
        cached_len: u8,
        tail_off: usize,
    }
    impl PartialEq for InnerList<'_> {
        #[inline(always)]
        fn eq(&self, other: &Self) -> bool {
            self.inner == other.inner && self.params == other.params
        }
    }
    impl Eq for InnerList<'_> {}
    impl core::hash::Hash for InnerList<'_> {
        #[inline(always)]
        fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
            self.inner.hash(state);
            self.params.hash(state);
        }
    }
    #[doc = "Zero-copy iterator over [`Item`] elements of an [`InnerList`]."]
    #[derive(Clone, Debug)]
    pub struct InnerListIter<'a> {
        raw: &'a [u8],
        items: [InnerItemSpan; INNER_INLINE],
        idx: u8,
        cached_len: u8,
        pos: usize,
    }
    #[doc = "Member of an RFC 9651 List or Dictionary value (either an [`Item`] or an [`InnerList`])."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum ListMember<'a> {
        #[doc = "Single structured item with optional parameters."]
        Item(Item<'a>),
        #[doc = "Parenthesized inner list of items with optional parameters."]
        InnerList(InnerList<'a>),
    }
    #[derive(Clone, Debug)]
    struct SfvCursor<'a> {
        raw: &'a [u8],
        pos: usize,
        started: bool,
        done: bool,
    }
    #[doc = "Zero-copy streaming iterator over RFC 9651 §3.1 List members."]
    #[derive(Clone, Debug)]
    pub struct ListIter<'a>(SfvCursor<'a>);
    #[doc = "Zero-copy streaming iterator over RFC 9651 §3.2 Dictionary `(key, ListMember)` entries."]
    #[derive(Clone, Debug)]
    pub struct DictIter<'a>(SfvCursor<'a>);
    #[doc = "Parameter `(key, value)` pair for RFC 9651 serialization."]
    pub type ParamEntry<'a> = (&'a [u8], BareItem<'a>);
    #[doc = "Item `(bare, params)` pair for RFC 9651 list and inner-list serialization."]
    pub type ItemEntry<'a> = (BareItem<'a>, &'a [ParamEntry<'a>]);
    #[doc = "Dictionary `(key, bare, params)` entry for RFC 9651 dictionary serialization."]
    pub type DictEntry<'a> = (&'a [u8], BareItem<'a>, &'a [ParamEntry<'a>]);
    #[doc = "Member entry for RFC 9651 List and Dictionary serialization supporting both items and inner lists."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MemberEntry<'a> {
        #[doc = "Single structured item `(bare, params)`."]
        Item(BareItem<'a>, &'a [ParamEntry<'a>]),
        #[doc = "Parenthesized inner list `(items, params)`."]
        InnerList(&'a [ItemEntry<'a>], &'a [ParamEntry<'a>]),
    }
    #[doc = "Dictionary `(key, member)` entry supporting both items and inner lists."]
    pub type DictMemberEntry<'a> = (&'a [u8], MemberEntry<'a>);
    impl_error_display!(SfvError { InvalidSyntax => "invalid RFC 9651 Structured Field syntax", NumberOutOfRange => "RFC 9651 number out of range", InvalidKey => "invalid RFC 9651 key", InvalidValue => "invalid RFC 9651 bare item value", Overflow => "Structured Field sink overflow" });
    impl From<SinkOverflow> for SfvError {
        #[inline(always)]
        fn from(_: SinkOverflow) -> Self {
            Self::Overflow
        }
    }
    #[inline(always)]
    fn skip_sp(s: &[u8], i: &mut usize) {
        while *i < s.len() && s[*i] == b' ' {
            *i += 1;
        }
    }
    #[inline(always)]
    fn skip_ows(s: &[u8], i: &mut usize) {
        *i = crate::skip_ows(s, *i);
    }
    #[inline(always)]
    const fn swar_bad_key8(w: u64) -> u64 {
        (w | (swar_out8(w, b'a', b'z') & swar_out8(w, b'0', b'9') & !_swar::word_has_mask(w, b'-') & !_swar::word_has_mask(w, b'_'))) & 0x8080_8080_8080_8080
    }
    #[inline(always)]
    fn bad_b64_16(c: &[u8; 16]) -> [u8; 16] {
        let mut r = [0u8; 16];
        for i in 0..16 {
            let b = c[i];
            r[i] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'+').min(b ^ b'/');
        }
        r
    }
    #[inline(always)]
    fn scan_tail(s: &[u8], mut i: usize, flag: u16, swar_bad: impl Fn(u64) -> u64) -> usize {
        let Some(&b) = s.get(i) else {
            return i;
        };
        if (CHAR_FLAGS[b as usize] & flag) == 0 {
            return i;
        }
        i += 1;
        while i + 8 <= s.len() {
            let m = swar_bad(read_le_u64(s, i));
            if m != 0 {
                i += (m.trailing_zeros() >> 3) as usize;
                break;
            }
            i += 8;
        }
        while let Some(&c) = s.get(i) {
            if (CHAR_FLAGS[c as usize] & flag) != 0 {
                i += 1;
            } else {
                break;
            }
        }
        i
    }
    #[inline(always)]
    fn scan_key_tail(s: &[u8], i: usize) -> usize {
        scan_tail(s, i, CF_SFV_KEY, swar_bad_key8)
    }
    #[inline(always)]
    fn scan_token_tail(s: &[u8], i: usize) -> usize {
        scan_tail(s, i, CF_SFV_TOKEN, swar_bad_alnum8)
    }
    #[inline(always)]
    fn scan_key_end(s: &[u8], start: usize) -> Option<usize> {
        let &b0 = s.get(start)?;
        (b0.is_ascii_lowercase() || b0 == b'*').then(|| scan_key_tail(s, start + 1))
    }
    #[inline(always)]
    fn scan_token_end(s: &[u8], start: usize) -> Option<usize> {
        let &b0 = s.get(start)?;
        (b0.is_ascii_alphabetic() || b0 == b'*').then(|| scan_token_tail(s, start + 1))
    }
    #[inline(always)]
    fn is_valid_key(k: &[u8]) -> bool {
        scan_key_end(k, 0) == Some(k.len())
    }
    #[inline]
    fn is_valid_sfv_base64(b: &[u8]) -> bool {
        if b.is_empty() {
            return true;
        }
        let Some(pad) = b64_pad_len(b) else { return false };
        let body = &b[..b.len() - pad];
        if body.len() >= 16 {
            if !scan_all_16(body, bad_b64_16) {
                return false;
            }
        } else if body.iter().any(|&c| (CHAR_FLAGS[c as usize] & CF_SFV_B64) == 0) {
            return false;
        }
        b64_trailing_bits_ok(b, pad)
    }
    #[inline(always)]
    fn lower_hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    #[inline]
    fn is_valid_display_string(s: &[u8]) -> bool {
        let (mut i, mut utf8) = (0usize, Utf8ByteStepper::new());
        while i < s.len() {
            if utf8.is_complete() {
                while i + 8 <= s.len() {
                    let w = read_le_u64(s, i);
                    let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b'"') | _swar::word_has_mask(w, b'%');
                    if m != 0 {
                        i += (m.trailing_zeros() >> 3) as usize;
                        break;
                    }
                    i += 8;
                }
                if i == s.len() {
                    break;
                }
            }
            let b = match s[i] {
                b'%' => {
                    let Some(&[h0, h1]) = s.get(i + 1..i + 3) else { return false };
                    let (Some(n0), Some(n1)) = (lower_hex_val(h0), lower_hex_val(h1)) else { return false };
                    i += 3;
                    (n0 << 4) | n1
                }
                c if (0x20..=0x7e).contains(&c) && c != b'"' => {
                    i += 1;
                    c
                }
                _ => return false,
            };
            if !utf8.push(b) {
                return false;
            }
        }
        utf8.is_complete()
    }
    #[inline]
    fn walk_raw_string<'a>(raw: &'a [u8], unescape: bool, err: SfvError, mut on_slice: impl FnMut(&'a [u8]) -> Result<(), SfvError>) -> Result<(), SfvError> {
        let mut i = 0usize;
        while i < raw.len() {
            let next = scan_clean_quoted(raw, i);
            if next > i {
                on_slice(&raw[i..next])?;
            }
            if next == raw.len() {
                break;
            }
            ensure!(raw[next] == b'\\' && matches!(raw.get(next + 1), Some(b'"' | b'\\')), err);
            on_slice(&raw[next + usize::from(unescape)..next + 2])?;
            i = next + 2;
        }
        Ok(())
    }
    #[inline]
    fn finish_member_delim(raw: &[u8], pos: &mut usize) -> Result<bool, SfvError> {
        let p = *pos;
        if p == raw.len() {
            return Ok(true);
        }
        if raw[p] == b',' {
            if p + 2 < raw.len() && raw[p + 1] == b' ' && !matches!(raw[p + 2], b' ' | b'\t') {
                *pos = p + 2;
                return Ok(false);
            }
            *pos = p + 1;
            skip_ows(raw, pos);
            ensure!(*pos < raw.len(), SfvError::InvalidSyntax);
            return Ok(false);
        }
        let mut after_sp = p;
        skip_sp(raw, &mut after_sp);
        if after_sp == raw.len() {
            *pos = after_sp;
            return Ok(true);
        }
        skip_ows(raw, pos);
        ensure!(*pos < raw.len() && raw[*pos] == b',', SfvError::InvalidSyntax);
        *pos += 1;
        skip_ows(raw, pos);
        ensure!(*pos < raw.len(), SfvError::InvalidSyntax);
        Ok(false)
    }
    #[inline]
    fn parse_key<'a, const VALIDATE: bool>(s: &'a [u8], i: &mut usize) -> Result<&'a [u8], SfvError> {
        let start = *i;
        ensure!(start < s.len(), SfvError::InvalidSyntax);
        let end = if VALIDATE { scan_key_end(s, start).ok_or(SfvError::InvalidKey)? } else { scan_key_tail(s, start + 1) };
        *i = end;
        Ok(&s[start..end])
    }
    #[inline(never)]
    fn parse_int_or_dec<'a, const VALIDATE: bool>(s: &'a [u8], i: &mut usize, allow_dec: bool) -> Result<BareItem<'a>, SfvError> {
        let len = s.len();
        let neg = s.get(*i) == Some(&b'-');
        if neg {
            *i += 1;
        }
        let mut p = *i;
        let (mut val, mut int_digits) = (0i64, 0u8);
        while p + 4 <= len && (!VALIDATE || int_digits <= 11) {
            let w = crate::read_le_u32(s, p);
            if ((w | w.wrapping_sub(0x3030_3030) | w.wrapping_add(0x4646_4646)) & 0x8080_8080) != 0 {
                break;
            }
            let d = w & 0x0f0f_0f0f;
            let d = (d * 10 + (d >> 8)) & 0x00ff_00ff;
            val = val * 10_000 + ((d * 100 + (d >> 16)) & 0x0000_ffff) as i64;
            int_digits += 4;
            p += 4;
        }
        while p < len {
            let d = s[p].wrapping_sub(b'0');
            if d > 9 {
                break;
            }
            if VALIDATE {
                int_digits += 1;
                ensure!(int_digits <= 15, SfvError::NumberOutOfRange);
            }
            (val, p) = (val * 10 + d as i64, p + 1);
        }
        *i = p;
        if VALIDATE {
            ensure!(int_digits > 0, SfvError::InvalidSyntax);
        }
        if (allow_dec || VALIDATE) && s.get(*i) == Some(&b'.') {
            if VALIDATE {
                ensure!(allow_dec, SfvError::InvalidSyntax);
                ensure!(int_digits <= 12, SfvError::NumberOutOfRange);
            }
            *i += 1;
            let (mut frac_val, mut frac) = (0i64, 0u8);
            while let Some(&b) = s.get(*i) {
                let d = b.wrapping_sub(b'0');
                if d > 9 {
                    break;
                }
                frac += 1;
                if VALIDATE {
                    ensure!(frac <= 3, SfvError::InvalidSyntax);
                }
                (frac_val, *i) = (frac_val * 10 + d as i64, *i + 1);
            }
            if VALIDATE {
                ensure!(frac > 0, SfvError::InvalidSyntax);
            }
            let total = val * 1000
                + frac_val
                    * match frac {
                        1 => 100,
                        2 => 10,
                        _ => 1,
                    };
            return Ok(BareItem::Decimal(if neg { -total } else { total }));
        }
        Ok(BareItem::Integer(if neg { -val } else { val }))
    }
    #[inline(never)]
    fn parse_bare_item<'a, const VALIDATE: bool>(s: &'a [u8], i: &mut usize) -> Result<BareItem<'a>, SfvError> {
        match *s.get(*i).ok_or(SfvError::InvalidSyntax)? {
            b'-' | b'0'..=b'9' => parse_int_or_dec::<VALIDATE>(s, i, true),
            b'?' => {
                *i += 1;
                let b = *s.get(*i).ok_or(SfvError::InvalidSyntax)?;
                let res = if VALIDATE {
                    match b {
                        b'0' => false,
                        b'1' => true,
                        _ => return Err(SfvError::InvalidSyntax),
                    }
                } else {
                    b == b'1'
                };
                *i += 1;
                Ok(BareItem::Boolean(res))
            }
            b'"' => {
                *i += 1;
                let start = *i;
                loop {
                    *i = scan_clean_quoted(s, *i);
                    match s.get(*i) {
                        Some(b'"') => {
                            let out = &s[start..*i];
                            *i += 1;
                            return Ok(BareItem::String(out));
                        }
                        Some(b'\\') => {
                            *i += 1;
                            if VALIDATE {
                                ensure!(matches!(s.get(*i), Some(b'"' | b'\\')), SfvError::InvalidSyntax);
                            } else if *i >= s.len() {
                                return Err(SfvError::InvalidSyntax);
                            }
                            *i += 1;
                        }
                        _ => return Err(SfvError::InvalidSyntax),
                    }
                }
            }
            b':' => {
                *i += 1;
                if VALIDATE {
                    let start = *i;
                    let mut j = start;
                    while j + 16 <= s.len() && !crate::is_nonzero16(bad_b64_16(crate::chunk16(s, j))) {
                        j += 16;
                    }
                    while j < s.len() && (CHAR_FLAGS[s[j] as usize] & CF_SFV_B64) != 0 {
                        j += 1;
                    }
                    let mut pad = 0usize;
                    while j < s.len() && s[j] == b'=' && pad < 2 {
                        j += 1;
                        pad += 1;
                    }
                    ensure!(s.get(j) == Some(&b':'), SfvError::InvalidSyntax);
                    let out = &s[start..j];
                    if !out.is_empty() {
                        ensure!((out.len() & 3) == 0 && b64_trailing_bits_ok(out, pad), SfvError::InvalidSyntax);
                    }
                    *i = j + 1;
                    Ok(BareItem::ByteSequence(out))
                } else {
                    let (out, nx) = split_byte_swar(&s[*i..], b':');
                    ensure!(nx.is_some(), SfvError::InvalidSyntax);
                    *i += out.len() + 1;
                    Ok(BareItem::ByteSequence(out))
                }
            }
            b'@' => {
                *i += 1;
                match parse_int_or_dec::<VALIDATE>(s, i, false)? {
                    BareItem::Integer(n) => Ok(BareItem::Date(n)),
                    _ => Err(SfvError::InvalidSyntax),
                }
            }
            b'%' => {
                *i += 1;
                if VALIDATE {
                    ensure!(s.get(*i) == Some(&b'"'), SfvError::InvalidSyntax);
                    *i += 1;
                    let start = *i;
                    let (mut j, mut utf8) = (start, Utf8ByteStepper::new());
                    while j < s.len() {
                        if utf8.is_complete() {
                            while j + 8 <= s.len() {
                                let w = read_le_u64(s, j);
                                let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b'"') | _swar::word_has_mask(w, b'%');
                                if m != 0 {
                                    j += (m.trailing_zeros() >> 3) as usize;
                                    break;
                                }
                                j += 8;
                            }
                            if j == s.len() {
                                return Err(SfvError::InvalidSyntax);
                            }
                        }
                        match s[j] {
                            b'"' => {
                                ensure!(utf8.is_complete(), SfvError::InvalidSyntax);
                                let out = &s[start..j];
                                *i = j + 1;
                                return Ok(BareItem::DisplayString(out));
                            }
                            b'%' => {
                                let Some(&[h0, h1]) = s.get(j + 1..j + 3) else { return Err(SfvError::InvalidSyntax) };
                                let (Some(n0), Some(n1)) = (lower_hex_val(h0), lower_hex_val(h1)) else { return Err(SfvError::InvalidSyntax) };
                                ensure!(utf8.push((n0 << 4) | n1), SfvError::InvalidSyntax);
                                j += 3;
                            }
                            c if (0x20..=0x7e).contains(&c) => {
                                ensure!(utf8.push(c), SfvError::InvalidSyntax);
                                j += 1;
                            }
                            _ => return Err(SfvError::InvalidSyntax),
                        }
                    }
                    Err(SfvError::InvalidSyntax)
                } else {
                    ensure!(*i < s.len(), SfvError::InvalidSyntax);
                    *i += 1;
                    let (out, nx) = split_byte_swar(&s[*i..], b'"');
                    ensure!(nx.is_some(), SfvError::InvalidSyntax);
                    *i += out.len() + 1;
                    Ok(BareItem::DisplayString(out))
                }
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'*' => {
                let start = *i;
                let end = if VALIDATE { scan_token_end(s, start).ok_or(SfvError::InvalidSyntax)? } else { scan_token_tail(s, start + 1) };
                *i = end;
                Ok(BareItem::Token(&s[start..end]))
            }
            _ => Err(SfvError::InvalidSyntax),
        }
    }
    #[inline(never)]
    fn parse_params<'a, const VALIDATE: bool>(s: &'a [u8], i: &mut usize) -> Result<Params<'a>, SfvError> {
        let (start, mut entries, mut len) = (*i, [ParamSpan::EMPTY; PARAMS_INLINE], 0u8);
        while s.get(*i) == Some(&b';') {
            *i += 1;
            skip_sp(s, i);
            let k_start = *i;
            let key = parse_key::<VALIDATE>(s, i)?;
            let k_end = *i;
            let (v_start, v_end) = if s.get(*i) == Some(&b'=') {
                *i += 1;
                let vs = *i;
                parse_bare_item::<VALIDATE>(s, i)?;
                (vs, *i)
            } else {
                (start, start)
            };
            if len != PARAMS_OVERFLOW {
                if let (Ok(k_off), Ok(k_len), Ok(v_off), Ok(v_len)) = (u16::try_from(k_start - start), u16::try_from(k_end - k_start), u16::try_from(v_start - start), u16::try_from(v_end - v_start)) {
                    if let Some(sp) = entries[..len as usize].iter_mut().find(|sp| sp.k_len == k_len && &s[start + sp.k_off as usize..start + sp.k_off as usize + sp.k_len as usize] == key) {
                        (sp.v_off, sp.v_len) = (v_off, v_len);
                    } else if (len as usize) < PARAMS_INLINE {
                        entries[len as usize] = ParamSpan { k_off, k_len, v_off, v_len };
                        len += 1;
                    } else {
                        len = PARAMS_OVERFLOW;
                    }
                } else {
                    len = PARAMS_OVERFLOW;
                }
            }
        }
        Ok(Params { raw: &s[start..*i], entries, len })
    }
    #[inline(always)]
    fn parse_params_opt<'a, const VALIDATE: bool>(s: &'a [u8], i: &mut usize) -> Result<Params<'a>, SfvError> {
        if s.get(*i) == Some(&b';') {
            parse_params::<VALIDATE>(s, i)
        } else {
            Ok(Params::EMPTY)
        }
    }
    fn skip_params_validated(s: &[u8], i: &mut usize) -> Result<(), SfvError> {
        while s.get(*i) == Some(&b';') {
            *i += 1;
            skip_sp(s, i);
            parse_key::<true>(s, i)?;
            if s.get(*i) == Some(&b'=') {
                *i += 1;
                parse_bare_item::<true>(s, i)?;
            }
        }
        Ok(())
    }
    #[inline(never)]
    fn parse_inner_list<'a>(s: &'a [u8], i: &mut usize) -> Result<InnerList<'a>, SfvError> {
        *i += 1;
        skip_sp(s, i);
        let (inner_start, mut items, mut cached_len, mut tail_off) = (*i, [InnerItemSpan::EMPTY; INNER_INLINE], 0u8, usize::MAX);
        while s.get(*i) != Some(&b')') {
            let bare_start = *i;
            parse_bare_item::<true>(s, i)?;
            let p_start = *i;
            if s.get(*i) == Some(&b';') {
                skip_params_validated(s, i)?;
            }
            let p_end = *i;
            if tail_off == usize::MAX {
                if (cached_len as usize) < INNER_INLINE
                    && let (Ok(bare_off), Ok(params_off), Ok(params_len)) = (u16::try_from(bare_start - inner_start), u16::try_from(p_start - inner_start), u16::try_from(p_end - p_start))
                {
                    items[cached_len as usize] = InnerItemSpan { bare_off, params_off, params_len };
                    cached_len += 1;
                } else {
                    tail_off = bare_start - inner_start;
                }
            }
            let mut sp = false;
            while s.get(*i) == Some(&b' ') {
                (*i, sp) = (*i + 1, true);
            }
            if s.get(*i) == Some(&b')') {
                break;
            }
            ensure!(sp, SfvError::InvalidSyntax);
        }
        let inner = &s[inner_start..*i];
        *i += 1;
        Ok(InnerList { inner, params: parse_params_opt::<true>(s, i)?, items, cached_len, tail_off: if tail_off == usize::MAX { inner.len() } else { tail_off } })
    }
    #[inline]
    fn parse_member<'a>(s: &'a [u8], i: &mut usize) -> Result<ListMember<'a>, SfvError> {
        if s.get(*i) == Some(&b'(') {
            Ok(ListMember::InnerList(parse_inner_list(s, i)?))
        } else {
            let bare = parse_bare_item::<true>(s, i)?;
            Ok(ListMember::Item(Item { bare, params: parse_params_opt::<true>(s, i)? }))
        }
    }
    #[inline(always)]
    fn as_parsed_bare(bare: BareItem<'_>) -> BareItem<'_> {
        match bare {
            BareItem::String(s) => BareItem::RawString(s),
            other => other,
        }
    }
    #[inline(always)]
    fn write_wrapped(pre: &[u8], body: &[u8], suf: u8, out: &mut dyn ByteSink) -> Result<(), SfvError> {
        out.try_extend_from_slice(pre)?;
        out.try_extend_from_slice(body)?;
        Ok(out.try_push(suf)?)
    }
    #[inline(never)]
    fn write_bare_item_impl<const TRUSTED: bool>(bare: BareItem<'_>, out: &mut dyn ByteSink) -> Result<(), SfvError> {
        match bare {
            BareItem::Integer(n) => {
                if !TRUSTED {
                    ensure!((-MAX_INT..=MAX_INT).contains(&n), SfvError::NumberOutOfRange);
                }
                write_i64_sink(n, out)?;
            }
            BareItem::Decimal(scaled) => {
                if !TRUSTED {
                    ensure!((-MAX_INT..=MAX_INT).contains(&scaled), SfvError::NumberOutOfRange);
                }
                let (mut buf, abs) = ([0u8; 24], scaled.unsigned_abs());
                let mut start = crate::fmt_u64_back(abs / 1000, &mut buf[..20]);
                if scaled < 0 {
                    start -= 1;
                    buf[start] = b'-';
                }
                buf[20] = b'.';
                let f = (abs % 1000) as u16;
                let (d0, d1, d2) = ((f / 100) as u8, ((f / 10) % 10) as u8, (f % 10) as u8);
                (buf[21], buf[22], buf[23]) = (b'0' + d0, b'0' + d1, b'0' + d2);
                out.try_extend_from_slice(
                    &buf[start
                        ..21 + if d2 != 0 {
                            3
                        } else if d1 != 0 {
                            2
                        } else {
                            1
                        }],
                )?;
            }
            BareItem::String(s) => write_quoted_escaped(s, |b| b != b'"' && b != b'\\', SfvError::InvalidValue, out)?,
            BareItem::RawString(s) => {
                if TRUSTED {
                    write_wrapped(b"\"", s, b'"', out)?;
                } else {
                    out.try_push(b'"')?;
                    walk_raw_string(s, false, SfvError::InvalidValue, |seg| Ok(out.try_extend_from_slice(seg)?))?;
                    out.try_push(b'"')?;
                }
            }
            BareItem::Token(t) => {
                if !TRUSTED {
                    ensure!(scan_token_end(t, 0) == Some(t.len()), SfvError::InvalidValue);
                }
                out.try_extend_from_slice(t)?;
            }
            BareItem::ByteSequence(b) => {
                if !TRUSTED {
                    ensure!(is_valid_sfv_base64(b), SfvError::InvalidValue);
                }
                write_wrapped(b":", b, b':', out)?;
            }
            BareItem::Boolean(b) => out.try_extend_from_slice(if b { b"?1" } else { b"?0" })?,
            BareItem::Date(n) => {
                if !TRUSTED {
                    ensure!((-MAX_INT..=MAX_INT).contains(&n), SfvError::NumberOutOfRange);
                }
                out.try_push(b'@')?;
                write_i64_sink(n, out)?;
            }
            BareItem::DisplayString(s) => {
                if !TRUSTED {
                    ensure!(is_valid_display_string(s), SfvError::InvalidValue);
                }
                write_wrapped(b"%\"", s, b'"', out)?;
            }
        }
        Ok(())
    }
    #[inline(always)]
    fn write_bare_item(bare: BareItem<'_>, out: &mut dyn ByteSink) -> Result<(), SfvError> {
        write_bare_item_impl::<false>(bare, out)
    }
    #[inline]
    fn write_param_kv<const TRUSTED: bool>(k: &[u8], v: BareItem<'_>, out: &mut dyn ByteSink) -> Result<(), SfvError> {
        out.try_push(b';')?;
        out.try_extend_from_slice(k)?;
        if v != BareItem::Boolean(true) {
            out.try_push(b'=')?;
            write_bare_item_impl::<TRUSTED>(v, out)?;
        }
        Ok(())
    }
    #[inline(always)]
    fn hash_key(k: &[u8], seed: u64) -> usize {
        if k.len() <= 8 {
            let mut b = [0u8; 8];
            b[..k.len()].copy_from_slice(k);
            let mut x = u64::from_le_bytes(b) ^ seed ^ (k.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            x ^= x >> 33;
            x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
            x ^= x >> 33;
            x as usize
        } else {
            crate::hash_bytes_wy::<false>(k, seed) as usize
        }
    }
    #[cfg(feature = "alloc")]
    #[cold]
    #[inline(never)]
    fn write_dedup_alloc<'a, V: Copy>(
        init: &[(&'a [u8], V)], rest: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, mut emit: impl FnMut(usize, &'a [u8], V, &mut dyn ByteSink) -> Result<(), SfvError>, out: &mut dyn ByteSink,
    ) -> Result<(), SfvError> {
        let (seed, mut entries) = (_swar::next_intmap_seed(), alloc::vec::Vec::with_capacity(init.len() * 2));
        entries.extend_from_slice(init);
        let rebuild = |es: &[(&'a [u8], V)], cap: usize| {
            let (mut tab, mask) = (alloc::vec![0u32; cap], cap - 1);
            for (idx, &(ek, _)) in es.iter().enumerate() {
                let mut s = hash_key(ek, seed) & mask;
                while tab[s] != 0 {
                    s = (s + 1) & mask;
                }
                tab[s] = (idx + 1) as u32;
            }
            (tab, mask)
        };
        let (mut tab, mut mask) = rebuild(&entries, 128);
        for item in rest {
            let (k, v) = item?;
            if (entries.len() + 1) * 2 > tab.len() {
                (tab, mask) = rebuild(&entries, tab.len() * 2);
            }
            let mut s = hash_key(k, seed) & mask;
            loop {
                let e = tab[s];
                if e == 0 {
                    tab[s] = (entries.len() + 1) as u32;
                    entries.push((k, v));
                    break;
                }
                let idx = (e - 1) as usize;
                if entries[idx].0 == k {
                    entries[idx].1 = v;
                    break;
                }
                s = (s + 1) & mask;
            }
        }
        for (idx, &(k, v)) in entries.iter().enumerate() {
            emit(idx, k, v, out)?;
        }
        Ok(())
    }
    type DedupSpillFn<'a, V> = fn(
        &[(&'a [u8], V)],
        (&'a [u8], V),
        &mut dyn Iterator<Item = Result<(&'a [u8], V), SfvError>>,
        V,
        &mut dyn FnMut(usize, &'a [u8], V, &mut dyn ByteSink) -> Result<(), SfvError>,
        &mut dyn ByteSink,
    ) -> Result<(), SfvError>;
    #[cold]
    #[inline(never)]
    fn dedup_stack_table<'a, const CAP: usize, const TAB: usize, V: Copy>(
        seed: u64, init: &[(&'a [u8], V)], mut iter: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, default_v: V, mut emit: impl FnMut(usize, &'a [u8], V, &mut dyn ByteSink) -> Result<(), SfvError>,
        out: &mut dyn ByteSink, on_spill: DedupSpillFn<'a, V>,
    ) -> Result<(), SfvError> {
        let (mask, mut entries, mut tab, mut len, mut spill) = (TAB - 1, [(&[][..], default_v); CAP], [0u16; TAB], 0usize, None);
        for item in init.iter().map(|&x| Ok(x)).chain(&mut iter) {
            let (k, v) = item?;
            let mut s = hash_key(k, seed) & mask;
            loop {
                let e = tab[s];
                if e == 0 {
                    if len == CAP {
                        spill = Some((k, v));
                        break;
                    }
                    (entries[len], tab[s], len) = ((k, v), (len + 1) as u16, len + 1);
                    break;
                }
                let idx = (e - 1) as usize;
                if entries[idx].0 == k {
                    entries[idx].1 = v;
                    break;
                }
                s = (s + 1) & mask;
            }
            if spill.is_some() {
                break;
            }
        }
        if let Some(first) = spill {
            return on_spill(&entries, first, &mut iter, default_v, &mut emit, out);
        }
        for (idx, &(k, v)) in entries[..len].iter().enumerate() {
            emit(idx, k, v, out)?;
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn try_dedup_32<'a, V: Copy>(
        init: &[(&'a [u8], V)], iter: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, default_v: V, emit: impl FnMut(usize, &'a [u8], V, &mut dyn ByteSink) -> Result<(), SfvError>, out: &mut dyn ByteSink,
    ) -> Result<(), SfvError> {
        dedup_stack_table::<32, 64, V>(0x517c_c1b7_2722_0a95, init, iter, default_v, emit, out, |entries, first, rest, dv, em, o| {
            #[cfg(feature = "alloc")]
            {
                let _ = dv;
                write_dedup_alloc(entries, core::iter::once(Ok(first)).chain(rest), em, o)
            }
            #[cfg(not(feature = "alloc"))]
            {
                dedup_stack_table::<256, 512, V>(_swar::next_intmap_seed(), entries, core::iter::once(Ok(first)).chain(rest), dv, em, o, |_, _, _, _, _, _| Err(SfvError::Overflow))
            }
        })
    }
    fn try_dedup_small<'a, V: Copy>(
        init: &[(&'a [u8], V)], mut iter: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, default_v: V, mut emit: impl FnMut(usize, &'a [u8], V, &mut dyn ByteSink) -> Result<(), SfvError>, out: &mut dyn ByteSink,
    ) -> Result<(), SfvError> {
        let (mut entries, mut len, mut spill) = ([(&[][..], default_v); 8], 0usize, None);
        for item in init.iter().map(|&x| Ok(x)).chain(&mut iter) {
            let (k, v) = item?;
            if let Some(e) = entries[..len].iter_mut().find(|e| e.0 == k) {
                e.1 = v;
            } else if len < 8 {
                entries[len] = (k, v);
                len += 1;
            } else {
                spill = Some((k, v));
                break;
            }
        }
        if let Some(first) = spill {
            return try_dedup_32(&entries, core::iter::once(Ok(first)).chain(iter), default_v, emit, out);
        }
        for (idx, &(k, v)) in entries[..len].iter().enumerate() {
            emit(idx, k, v, out)?;
        }
        Ok(())
    }
    #[inline(always)]
    fn emit_dedup_2<'a, V: Copy>((k0, v0): (&'a [u8], V), (k1, v1): (&'a [u8], V), mut emit: impl FnMut(usize, &'a [u8], V, &mut dyn ByteSink) -> Result<(), SfvError>, out: &mut dyn ByteSink) -> Result<(), SfvError> {
        if k0 == k1 {
            emit(0, k0, v1, out)
        } else {
            emit(0, k0, v0, out)?;
            emit(1, k1, v1, out)
        }
    }
    #[inline(always)]
    fn emit_dedup_3<'a, V: Copy>(
        (k0, v0): (&'a [u8], V), (k1, v1): (&'a [u8], V), (k2, v2): (&'a [u8], V), mut emit: impl FnMut(usize, &'a [u8], V, &mut dyn ByteSink) -> Result<(), SfvError>, out: &mut dyn ByteSink,
    ) -> Result<(), SfvError> {
        if k0 == k1 {
            if k0 == k2 {
                emit(0, k0, v2, out)
            } else {
                emit(0, k0, v1, out)?;
                emit(1, k2, v2, out)
            }
        } else if k2 == k0 {
            emit(0, k0, v2, out)?;
            emit(1, k1, v1, out)
        } else if k2 == k1 {
            emit(0, k0, v0, out)?;
            emit(1, k1, v2, out)
        } else {
            emit(0, k0, v0, out)?;
            emit(1, k1, v1, out)?;
            emit(2, k2, v2, out)
        }
    }
    fn write_dedup_iter<'a, V: Copy>(
        mut iter: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, default_v: V, mut emit: impl FnMut(usize, &'a [u8], V, &mut dyn ByteSink) -> Result<(), SfvError>, out: &mut dyn ByteSink,
    ) -> Result<(), SfvError> {
        let Some(e0) = iter.next().transpose()? else {
            return Ok(());
        };
        let Some(e1) = iter.next().transpose()? else {
            return emit(0, e0.0, e0.1, out);
        };
        let Some(e2) = iter.next().transpose()? else {
            return emit_dedup_2(e0, e1, emit, out);
        };
        let Some(e3) = iter.next().transpose()? else {
            return emit_dedup_3(e0, e1, e2, emit, out);
        };
        try_dedup_small(&[e0, e1, e2, e3], iter, default_v, emit, out)
    }
    #[inline(never)]
    fn write_params(params: &[ParamEntry<'_>], out: &mut dyn ByteSink) -> Result<(), SfvError> {
        match params {
            [] => Ok(()),
            [p0] => {
                ensure!(is_valid_key(p0.0), SfvError::InvalidKey);
                write_param_kv::<false>(p0.0, p0.1, out)
            }
            [p0, p1] => {
                ensure!(is_valid_key(p0.0) && is_valid_key(p1.0), SfvError::InvalidKey);
                emit_dedup_2(*p0, *p1, |_, k, v, o| write_param_kv::<false>(k, v, o), out)
            }
            [p0, p1, p2] => {
                ensure!(is_valid_key(p0.0) && is_valid_key(p1.0) && is_valid_key(p2.0), SfvError::InvalidKey);
                emit_dedup_3(*p0, *p1, *p2, |_, k, v, o| write_param_kv::<false>(k, v, o), out)
            }
            _ => try_dedup_small(
                &[],
                params.iter().enumerate().map(|(i, &(k, _))| {
                    ensure!(is_valid_key(k), SfvError::InvalidKey);
                    Ok((k, i))
                }),
                0usize,
                |_, k, i, o| write_param_kv::<false>(k, params[i].1, o),
                out,
            ),
        }
    }
    #[inline(never)]
    fn write_parsed_params(params: &Params<'_>, out: &mut dyn ByteSink) -> Result<(), SfvError> {
        if params.is_empty() {
            return Ok(());
        }
        if params.len != PARAMS_OVERFLOW {
            for sp in &params.entries[..params.len as usize] {
                let k = &params.raw[sp.k_off as usize..sp.k_off as usize + sp.k_len as usize];
                let v = if sp.v_len == 0 {
                    BareItem::Boolean(true)
                } else {
                    let mut pos = sp.v_off as usize;
                    as_parsed_bare(parse_bare_item::<false>(params.raw, &mut pos)?)
                };
                write_param_kv::<true>(k, v, out)?;
            }
            return Ok(());
        }
        write_dedup_iter(params.iter().map(|(k, v)| Ok((k, as_parsed_bare(v)))), BareItem::Boolean(true), |_, k, v, o| write_param_kv::<true>(k, v, o), out)
    }
    #[inline(never)]
    fn write_inner_list_entries(items: &[ItemEntry<'_>], params: &[ParamEntry<'_>], out: &mut dyn ByteSink) -> Result<(), SfvError> {
        out.try_push(b'(')?;
        for (idx, &(bare, iparams)) in items.iter().enumerate() {
            if idx > 0 {
                out.try_push(b' ')?;
            }
            write_bare_item(bare, out)?;
            write_params(iparams, out)?;
        }
        out.try_push(b')')?;
        write_params(params, out)
    }
    #[inline(never)]
    fn write_member_entry(m: MemberEntry<'_>, out: &mut dyn ByteSink) -> Result<(), SfvError> {
        match m {
            MemberEntry::Item(bare, params) => {
                write_bare_item(bare, out)?;
                write_params(params, out)
            }
            MemberEntry::InnerList(items, params) => write_inner_list_entries(items, params, out),
        }
    }
    impl<'a> Params<'a> {
        #[doc = "Empty parameter set."]
        pub const EMPTY: Self = Self { raw: b"", entries: [ParamSpan::EMPTY; PARAMS_INLINE], len: 0 };
        #[doc = "Returns the validated raw wire bytes of these parameters."]
        #[inline]
        pub const fn as_bytes(&self) -> &'a [u8] {
            self.raw
        }
        #[doc = "Returns `true` when no parameters are present."]
        #[inline]
        pub const fn is_empty(&self) -> bool {
            self.raw.is_empty()
        }
        #[doc = "Returns a zero-copy iterator over `(key, BareItem)` parameters."]
        #[inline]
        pub const fn iter(&self) -> ParamsIter<'a> {
            ParamsIter { raw: self.raw, pos: 0 }
        }
        #[doc = "Looks up `key`, returning the last value per RFC 9651 §3.1.2 overwrite rules."]
        #[inline]
        pub fn get(&self, key: &[u8]) -> Option<BareItem<'a>> {
            if self.raw.is_empty() {
                return None;
            }
            if self.len != PARAMS_OVERFLOW {
                let (klen, k0) = (key.len(), *key.first()?);
                for sp in &self.entries[..self.len as usize] {
                    let ko = sp.k_off as usize;
                    if sp.k_len as usize == klen && self.raw[ko] == k0 && &self.raw[ko..ko + klen] == key {
                        return if sp.v_len == 0 {
                            Some(BareItem::Boolean(true))
                        } else {
                            let mut pos = sp.v_off as usize;
                            parse_bare_item::<false>(self.raw, &mut pos).ok()
                        };
                    }
                }
                return None;
            }
            let mut found = None;
            for (k, v) in self.iter() {
                if k == key {
                    found = Some(v);
                }
            }
            found
        }
        #[doc = "Transactionally serializes these parsed parameters in canonical RFC 9651 form without double-escaping strings."]
        #[inline(always)]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            write_atomic(&mut crate::sink::DynSinkRef(out), |s| write_parsed_params(self, s))
        }
    }
    impl<'a> Iterator for ParamsIter<'a> {
        type Item = (&'a [u8], BareItem<'a>);
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.raw.get(self.pos) != Some(&b';') {
                return None;
            }
            self.pos += 1;
            skip_sp(self.raw, &mut self.pos);
            let key = parse_key::<false>(self.raw, &mut self.pos).ok()?;
            let val = if self.raw.get(self.pos) == Some(&b'=') {
                self.pos += 1;
                parse_bare_item::<false>(self.raw, &mut self.pos).ok()?
            } else {
                BareItem::Boolean(true)
            };
            Some((key, val))
        }
    }
    impl core::iter::FusedIterator for ParamsIter<'_> {}
    impl<'a> InnerList<'a> {
        #[doc = "Returns a zero-copy iterator over [`Item`] members of this inner list."]
        #[inline]
        pub const fn iter(&self) -> InnerListIter<'a> {
            InnerListIter { raw: self.inner, items: self.items, idx: 0, cached_len: self.cached_len, pos: self.tail_off }
        }
        #[inline(never)]
        fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, SfvError> {
            write_atomic(out, |s| {
                s.try_push(b'(')?;
                for (idx, it) in self.iter().enumerate() {
                    if idx > 0 {
                        s.try_push(b' ')?;
                    }
                    write_bare_item_impl::<true>(as_parsed_bare(it.bare), s)?;
                    write_parsed_params(&it.params, s)?;
                }
                s.try_push(b')')?;
                write_parsed_params(&self.params, s)
            })
        }
        #[doc = "Transactionally serializes this parsed [`InnerList`] in canonical RFC 9651 form without double-escaping strings."]
        #[inline(always)]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            self.encode_dyn(&mut crate::sink::DynSinkRef(out))
        }
    }
    impl<'a> Iterator for InnerListIter<'a> {
        type Item = Item<'a>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.idx < self.cached_len {
                let sp = self.items[self.idx as usize];
                self.idx += 1;
                let mut bpos = sp.bare_off as usize;
                return Some(Item {
                    bare: parse_bare_item::<false>(self.raw, &mut bpos).ok()?,
                    params: if sp.params_len == 0 {
                        Params::EMPTY
                    } else {
                        let mut ppos = sp.params_off as usize;
                        parse_params::<false>(self.raw, &mut ppos).ok()?
                    },
                });
            }
            skip_sp(self.raw, &mut self.pos);
            if self.pos >= self.raw.len() {
                return None;
            }
            Some(Item { bare: parse_bare_item::<false>(self.raw, &mut self.pos).ok()?, params: parse_params_opt::<false>(self.raw, &mut self.pos).ok()? })
        }
    }
    impl core::iter::FusedIterator for InnerListIter<'_> {}
    impl BareItem<'_> {
        #[doc = "Transactionally serializes this [`BareItem`] into `out`."]
        #[inline(always)]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            write_atomic(&mut crate::sink::DynSinkRef(out), |s| write_bare_item(*self, s))
        }
    }
    impl<'a> Item<'a> {
        #[doc = "Parses an RFC 9651 §4.2.3 Structured Field Item."]
        #[inline]
        pub fn parse(input: &'a [u8]) -> Result<Self, SfvError> {
            let mut i = 0usize;
            skip_sp(input, &mut i);
            let bare = parse_bare_item::<true>(input, &mut i)?;
            let params = parse_params_opt::<true>(input, &mut i)?;
            skip_sp(input, &mut i);
            ensure!(i == input.len(), SfvError::InvalidSyntax);
            Ok(Self { bare, params })
        }
        #[inline(never)]
        fn encode_dyn(&self, parsed: bool, out: &mut dyn ByteSink) -> Result<usize, SfvError> {
            write_atomic(out, |s| {
                write_bare_item(if parsed { as_parsed_bare(self.bare) } else { self.bare }, s)?;
                write_parsed_params(&self.params, s)
            })
        }
        #[doc = "Transactionally serializes this [`Item`] (escaping [`BareItem::String`]) and its canonical parameters into `out`."]
        #[inline(always)]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            self.encode_dyn(false, &mut crate::sink::DynSinkRef(out))
        }
        #[doc = "Transactionally serializes a parsed [`Item`] in canonical RFC 9651 form without double-escaping [`BareItem::String`]."]
        #[inline(always)]
        pub fn encode_parsed<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            self.encode_dyn(true, &mut crate::sink::DynSinkRef(out))
        }
    }
    impl ListMember<'_> {
        #[doc = "Transactionally serializes a parsed [`ListMember`] (item or inner list) in canonical RFC 9651 form without double-escaping strings."]
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            match self {
                Self::Item(it) => it.encode_parsed(out),
                Self::InnerList(il) => il.encode(out),
            }
        }
    }
    impl<'a> SfvCursor<'a> {
        #[inline(always)]
        const fn new(raw: &'a [u8]) -> Self {
            Self { raw, pos: 0, started: false, done: false }
        }
        #[inline]
        fn step<T>(&mut self, parse_one: impl FnOnce(&'a [u8], &mut usize) -> Result<T, SfvError>) -> Option<Result<T, SfvError>> {
            if self.done {
                return None;
            }
            if !self.started {
                self.started = true;
                skip_sp(self.raw, &mut self.pos);
                if self.pos == self.raw.len() {
                    self.done = true;
                    return None;
                }
            }
            let item = match parse_one(self.raw, &mut self.pos) {
                Ok(v) => v,
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            };
            match finish_member_delim(self.raw, &mut self.pos) {
                Ok(d) => {
                    self.done = d;
                    Some(Ok(item))
                }
                Err(e) => {
                    self.done = true;
                    Some(Err(e))
                }
            }
        }
    }
    impl<'a> Iterator for ListIter<'a> {
        type Item = Result<ListMember<'a>, SfvError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            self.0.step(parse_member)
        }
    }
    impl core::iter::FusedIterator for ListIter<'_> {}
    impl<'a> Iterator for DictIter<'a> {
        type Item = Result<(&'a [u8], ListMember<'a>), SfvError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            self.0.step(|raw, pos| {
                let key = parse_key::<true>(raw, pos)?;
                Ok((
                    key,
                    if raw.get(*pos) == Some(&b'=') {
                        *pos += 1;
                        parse_member(raw, pos)?
                    } else {
                        ListMember::Item(Item { bare: BareItem::Boolean(true), params: parse_params_opt::<true>(raw, pos)? })
                    },
                ))
            })
        }
    }
    impl core::iter::FusedIterator for DictIter<'_> {}
    #[doc = "Parses an RFC 9651 §4.2.3 Structured Field Item."]
    #[inline]
    pub fn parse_item(input: &[u8]) -> Result<Item<'_>, SfvError> {
        Item::parse(input)
    }
    #[doc = "Parses an RFC 9651 §4.2.1 Structured Field List into a zero-copy streaming [`ListIter`]."]
    #[inline]
    pub const fn parse_list(input: &[u8]) -> ListIter<'_> {
        ListIter(SfvCursor::new(input))
    }
    #[doc = "Parses an RFC 9651 §4.2.2 Structured Field Dictionary into a zero-copy streaming [`DictIter`]."]
    #[inline]
    pub const fn parse_dict(input: &[u8]) -> DictIter<'_> {
        DictIter(SfvCursor::new(input))
    }
    #[inline(never)]
    fn unescape_string_dyn(raw: &[u8], out: &mut dyn ByteSink) -> Result<usize, SfvError> {
        write_atomic(out, |s| walk_raw_string(raw, true, SfvError::InvalidSyntax, |seg| Ok(s.try_extend_from_slice(seg)?)))
    }
    #[doc = "Unescapes a parsed [`BareItem::String`] slice (`\\\"` and `\\\\`) into `out` without heap allocation."]
    #[inline(always)]
    pub fn unescape_string<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> Result<usize, SfvError> {
        unescape_string_dyn(raw, &mut crate::sink::DynSinkRef(out))
    }
    #[inline]
    fn write_comma_items<T>(items: &[T], out: &mut dyn ByteSink, mut f: impl FnMut(&T, &mut dyn ByteSink) -> Result<(), SfvError>) -> Result<usize, SfvError> {
        if out.is_unbounded() && !items.is_empty() {
            out.reserve(items.len() * 8);
        }
        write_atomic(out, |s| {
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    s.try_extend_from_slice(b", ")?;
                }
                f(item, s)?;
            }
            Ok(())
        })
    }
    #[inline]
    fn write_dict_kv(idx: usize, k: &[u8], m: MemberEntry<'_>, s: &mut dyn ByteSink) -> Result<(), SfvError> {
        if idx > 0 {
            s.try_extend_from_slice(b", ")?;
        }
        s.try_extend_from_slice(k)?;
        match m {
            MemberEntry::Item(BareItem::Boolean(true), params) => write_params(params, s),
            other => {
                s.try_push(b'=')?;
                write_member_entry(other, s)
            }
        }
    }
    #[doc = "Transactionally serializes RFC 9651 parameters into `out` (canonical form, omitting `=?1` for boolean `true`)."]
    #[inline(always)]
    pub fn encode_params<S: ByteSink + ?Sized>(params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        write_atomic(&mut crate::sink::DynSinkRef(out), |s| write_params(params, s))
    }
    #[inline(never)]
    fn encode_item_dyn(bare: BareItem<'_>, params: &[ParamEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, SfvError> {
        write_atomic(out, |s| {
            write_bare_item(bare, s)?;
            write_params(params, s)
        })
    }
    #[doc = "Transactionally serializes an RFC 9651 Item (`bare` + `params`) into `out`."]
    #[inline(always)]
    pub fn encode_item<S: ByteSink + ?Sized>(bare: BareItem<'_>, params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        encode_item_dyn(bare, params, &mut crate::sink::DynSinkRef(out))
    }
    #[doc = "Transactionally serializes an RFC 9651 Inner List into `out`."]
    #[inline(always)]
    pub fn encode_inner_list<S: ByteSink + ?Sized>(items: &[ItemEntry<'_>], params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        write_atomic(&mut crate::sink::DynSinkRef(out), |s| write_inner_list_entries(items, params, s))
    }
    #[inline(never)]
    fn encode_list_dyn(items: &[ItemEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, SfvError> {
        write_comma_items(items, out, |&(bare, params), s| {
            write_bare_item(bare, s)?;
            write_params(params, s)
        })
    }
    #[doc = "Transactionally serializes an RFC 9651 List of items into `out`."]
    #[inline(always)]
    pub fn encode_list<S: ByteSink + ?Sized>(items: &[ItemEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        encode_list_dyn(items, &mut crate::sink::DynSinkRef(out))
    }
    #[inline(never)]
    fn encode_list_members_dyn(members: &[MemberEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, SfvError> {
        write_comma_items(members, out, |&m, s| write_member_entry(m, s))
    }
    #[doc = "Transactionally serializes an RFC 9651 List of items and/or inner lists into `out`."]
    #[inline(always)]
    pub fn encode_list_members<S: ByteSink + ?Sized>(members: &[MemberEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        encode_list_members_dyn(members, &mut crate::sink::DynSinkRef(out))
    }
    #[inline(never)]
    fn encode_dict_dyn(entries: &[DictEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, SfvError> {
        if out.is_unbounded() && !entries.is_empty() {
            out.reserve(entries.len() * 12);
        }
        write_atomic(out, |s| {
            write_dedup_iter(
                entries.iter().enumerate().map(|(i, &(k, _, _))| {
                    ensure!(is_valid_key(k), SfvError::InvalidKey);
                    Ok((k, i))
                }),
                0usize,
                |idx, k, i, o| write_dict_kv(idx, k, MemberEntry::Item(entries[i].1, entries[i].2), o),
                s,
            )
        })
    }
    #[doc = "Transactionally serializes an RFC 9651 Dictionary of `(key, bare, params)` entries into `out` (deduplicating duplicate keys per RFC 9651 §3.2 last-write-wins)."]
    #[inline(always)]
    pub fn encode_dict<S: ByteSink + ?Sized>(entries: &[DictEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        encode_dict_dyn(entries, &mut crate::sink::DynSinkRef(out))
    }
    #[inline(never)]
    fn encode_dict_members_dyn(entries: &[DictMemberEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, SfvError> {
        if out.is_unbounded() && !entries.is_empty() {
            out.reserve(entries.len() * 12);
        }
        write_atomic(out, |s| {
            write_dedup_iter(
                entries.iter().enumerate().map(|(i, &(k, _))| {
                    ensure!(is_valid_key(k), SfvError::InvalidKey);
                    Ok((k, i))
                }),
                0usize,
                |idx, k, i, o| write_dict_kv(idx, k, entries[i].1, o),
                s,
            )
        })
    }
    #[doc = "Transactionally serializes an RFC 9651 Dictionary supporting both items and inner lists into `out` (deduplicating duplicate keys per RFC 9651 §3.2 last-write-wins)."]
    #[inline(always)]
    pub fn encode_dict_members<S: ByteSink + ?Sized>(entries: &[DictMemberEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        encode_dict_members_dyn(entries, &mut crate::sink::DynSinkRef(out))
    }
}

doc_struct! { /// Canonical RFC 9218 §4 HTTP Extensible Priority parameters (`u` urgency `0..=7`, `i` incremental delivery).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct ExtensiblePriority { urgency: u8 => "Urgency level (`0` = highest, `7` = lowest, default `3`).";
    incremental: bool => "Whether response bytes can be processed incrementally (default `false`)."; } }
impl_default!(ExtensiblePriority => Self::DEFAULT);
impl ExtensiblePriority {
    #[doc = "Default RFC 9218 priority (`urgency = 3`, `incremental = false`)."]
    pub const DEFAULT: Self = Self { urgency: 3, incremental: false };
    #[doc = "Creates a validated [`ExtensiblePriority`], clamping `urgency` to `0..=7`."]
    #[inline(always)]
    pub const fn new(urgency: u8, incremental: bool) -> Self {
        Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental }
    }
    #[cold]
    #[inline(never)]
    fn parse_into_slow<const MERGE: bool>(&mut self, input: &[u8]) -> Option<()> {
        let (mut seen_u, mut val_u, mut seen_i, mut val_i) = (false, None, false, None);
        for entry in sfv::parse_dict(input) {
            let (key, member) = entry.ok()?;
            if key == b"u" {
                seen_u = true;
                val_u = match member {
                    sfv::ListMember::Item(sfv::Item { bare: sfv::BareItem::Integer(n), .. }) if (0..=7).contains(&n) => Some(n as u8),
                    _ => None,
                };
            } else if key == b"i" {
                seen_i = true;
                val_i = match member {
                    sfv::ListMember::Item(sfv::Item { bare: sfv::BareItem::Boolean(b), .. }) => Some(b),
                    _ => None,
                };
            }
        }
        if seen_u {
            match val_u {
                Some(u) => self.urgency = u,
                None if !MERGE => self.urgency = Self::DEFAULT.urgency,
                None => {}
            }
        }
        if seen_i {
            match val_i {
                Some(b) => self.incremental = b,
                None if !MERGE => self.incremental = Self::DEFAULT.incremental,
                None => {}
            }
        }
        Some(())
    }
    #[inline(always)]
    fn parse_into<const MERGE: bool>(&mut self, input: &[u8]) -> Option<()> {
        match input {
            [] => Some(()),
            [b'i'] => {
                self.incremental = true;
                Some(())
            }
            [b'u', b'=', d @ b'0'..=b'7'] => {
                self.urgency = d - b'0';
                Some(())
            }
            [b'u', b'=', d @ b'0'..=b'7', b',', b' ', b'i'] | [b'u', b'=', d @ b'0'..=b'7', b',', b'i'] | [b'i', b',', b' ', b'u', b'=', d @ b'0'..=b'7'] | [b'i', b',', b'u', b'=', d @ b'0'..=b'7'] => {
                (self.urgency, self.incremental) = (d - b'0', true);
                Some(())
            }
            [b'i', b'=', b'?', b @ (b'0' | b'1')] => {
                self.incremental = *b == b'1';
                Some(())
            }
            [b'u', b'=', d @ b'0'..=b'7', b',', b' ', b'i', b'=', b'?', b @ (b'0' | b'1')] => {
                (self.urgency, self.incremental) = (d - b'0', *b == b'1');
                Some(())
            }
            _ => self.parse_into_slow::<MERGE>(input),
        }
    }
    #[doc = "Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload) in a single O(n) pass."]
    #[inline]
    pub fn parse(input: &[u8]) -> Option<Self> {
        let mut out = Self::DEFAULT;
        out.parse_into::<false>(input)?;
        Some(out)
    }
    #[doc = "Merges an additional RFC 9218 `Priority` header or `PRIORITY_UPDATE` payload into `self` in place, returning `None` without modifying `self` if `input` is malformed."]
    #[inline]
    pub fn merge(&mut self, input: &[u8]) -> Option<()> {
        let mut next = *self;
        next.parse_into::<true>(input)?;
        *self = next;
        Some(())
    }
    #[doc = "Parses multiple `Priority` header field values in order per RFC 9110 §5.3 / RFC 9651 §4.2."]
    #[inline]
    pub fn parse_headers<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Option<Self> {
        let mut out = Self::DEFAULT;
        for v in values {
            out.parse_into::<false>(v)?;
        }
        Some(out)
    }
    #[doc = "Parses multiple `Priority` header field values in order, falling back to [`Self::DEFAULT`] if any value is malformed."]
    #[inline]
    pub fn parse_headers_or_default<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Self {
        Self::parse_headers(values).unwrap_or_default()
    }
    #[doc = "Alias for [`Self::parse`] matching HTTP/2 `StreamPriority::try_parse`."]
    #[inline]
    pub fn try_parse(input: &[u8]) -> Option<Self> {
        Self::parse(input)
    }
    #[doc = "Parses an RFC 9218 §4 priority value, falling back to [`Self::DEFAULT`] if `input` is malformed."]
    #[inline]
    pub fn parse_or_default(input: &[u8]) -> Self {
        Self::parse(input).unwrap_or_default()
    }
    #[doc = "Serializes this [`ExtensiblePriority`] into RFC 9218 Structured Fields wire bytes in `out` (omitting defaults)."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> {
        let (u, mut buf) = (self.urgency.min(7), [0u8; 6]);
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
