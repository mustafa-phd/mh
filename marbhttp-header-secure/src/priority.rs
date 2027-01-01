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
///
/// ```
/// use marbhttp_header_secure::{sfv::{encode_item, parse_item, BareItem}, SliceSink};
/// let item = parse_item(b"42;foo=bar").unwrap();
/// assert_eq!(item.bare, BareItem::Integer(42));
/// let mut buf = [0u8; 32];
/// let mut sink = SliceSink::new(&mut buf);
/// encode_item(item.bare, &[(b"foo", BareItem::Token(b"bar"))], &mut sink).unwrap();
/// assert_eq!(sink.as_slice(), b"42;foo=bar");
/// ```
pub mod sfv {
    use crate::{
        _swar, base64, doc_enum, ensure, impl_error_display, lower_hex_nibble, read_le_u64, scan_clean_quoted, sink::write_atomic, split_byte_swar, swar_bad_alnum8, swar_bad_vchar8, swar_out8, write_i64_sink,
        write_quoted_escaped, ByteSink, Utf8ByteStepper, CF_SFV_B64, CF_SFV_KEY, CF_SFV_TOKEN, CHAR_FLAGS,
    };

    pub(crate) const MAX_INT: i64 = 999_999_999_999_999;
    pub(crate) const MIN_INT: i64 = -MAX_INT;

    doc_enum! {
        /// Error returned when parsing or serializing an RFC 9651 Structured Field Value.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum SfvError {
            InvalidSyntax => "Structured Field violated RFC 9651 syntax.";
            NumberOutOfRange => "Structured Field integer or decimal exceeded RFC 9651 range.";
            InvalidKey => "Structured Field key or parameter name was invalid.";
            InvalidValue => "Structured Field bare item value was invalid for serialization.";
            Overflow => "Destination [`ByteSink`] overflowed.";
        }
    }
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
    #[doc = "Zero-copy RFC 9651 §3.1.2 Parameters slice (`;k=v;k2`)."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct Params<'a> {
        raw: &'a [u8],
    }
    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(core::mem::size_of::<Params<'_>>() == 16);
        assert!(core::mem::size_of::<Item<'_>>() <= 40);
        assert!(core::mem::size_of::<InnerList<'_>>() == 32);
        assert!(core::mem::size_of::<ListMember<'_>>() <= 48);
    };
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
    #[doc = "Zero-copy RFC 9651 §3.1.1 Inner List (`(item1 item2);params`)."]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct InnerList<'a> {
        inner: &'a [u8],
        #[doc = "Parameters attached to the inner list."]
        pub params: Params<'a>,
    }
    #[cfg(feature = "alloc")]
    impl<'a> InnerList<'a> {
        #[inline(always)]
        pub(crate) const fn raw_inner(&self) -> &'a [u8] {
            self.inner
        }
        #[inline(always)]
        pub(crate) const fn from_validated_inner(inner: &'a [u8]) -> Self {
            Self { inner, params: Params { raw: b"" } }
        }
    }
    #[doc = "Zero-copy iterator over [`Item`] elements of an [`InnerList`]."]
    #[derive(Clone, Debug)]
    pub struct InnerListIter<'a> {
        raw: &'a [u8],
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
        trusted: bool,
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
    impl_error_display!(SfvError {
        InvalidSyntax => "invalid RFC 9651 Structured Field syntax",
        NumberOutOfRange => "RFC 9651 number out of range",
        InvalidKey => "invalid RFC 9651 key",
        InvalidValue => "invalid RFC 9651 bare item value",
        Overflow => "Structured Field sink overflow"
    });
    crate::impl_from_sink_overflow!(SfvError => Overflow);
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
    #[inline]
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
    pub(crate) fn scan_key_end(s: &[u8], start: usize) -> Option<usize> {
        let &b0 = s.get(start)?;
        (b0.is_ascii_lowercase() || b0 == b'*').then(|| scan_key_tail(s, start + 1))
    }
    #[inline(always)]
    pub(crate) fn scan_token_end(s: &[u8], start: usize) -> Option<usize> {
        let &b0 = s.get(start)?;
        (b0.is_ascii_alphabetic() || b0 == b'*').then(|| scan_token_tail(s, start + 1))
    }
    #[inline(always)]
    pub(crate) fn is_valid_key(k: &[u8]) -> bool {
        scan_key_end(k, 0) == Some(k.len())
    }
    #[inline]
    fn is_valid_sfv_base64(b: &[u8]) -> bool {
        base64::is_valid_standard(b, true)
    }
    #[inline]
    fn scan_display_string_end<const REQUIRE_QUOTE: bool>(s: &[u8], start: usize) -> Option<usize> {
        let (mut i, mut utf8) = (start, Utf8ByteStepper::new());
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
                b'"' if REQUIRE_QUOTE => return utf8.is_complete().then_some(i),
                b'%' => {
                    let [h0, h1] = *s.get(i + 1..i + 3)?.first_chunk::<2>()?;
                    let (n0, n1) = (lower_hex_nibble(h0)?, lower_hex_nibble(h1)?);
                    i += 3;
                    (n0 << 4) | n1
                }
                c if (0x20..=0x7e).contains(&c) && c != b'"' => {
                    i += 1;
                    c
                }
                _ => return None,
            };
            if !utf8.push(b) {
                return None;
            }
        }
        (!REQUIRE_QUOTE && utf8.is_complete()).then_some(i)
    }
    #[inline(always)]
    fn is_valid_display_string(s: &[u8]) -> bool {
        scan_display_string_end::<false>(s, 0).is_some()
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
    #[cfg(all(feature = "alloc", feature = "proto-h2-h3"))]
    #[inline]
    pub(crate) fn parse_bare_item_at<'a>(s: &'a [u8], i: &mut usize) -> Result<BareItem<'a>, SfvError> {
        parse_bare_item::<true>(s, i)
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
                    while j + 16 <= s.len() && !crate::is_nonzero16(crate::bad_b64_16(crate::chunk16(s, j))) {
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
                        ensure!((out.len() & 3) == 0 && base64::trailing_bits_ok(out, pad), SfvError::InvalidSyntax);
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
                    let end = scan_display_string_end::<true>(s, start).ok_or(SfvError::InvalidSyntax)?;
                    *i = end + 1;
                    Ok(BareItem::DisplayString(&s[start..end]))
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
        let start = *i;
        while s.get(*i) == Some(&b';') {
            *i += 1;
            skip_sp(s, i);
            parse_key::<VALIDATE>(s, i)?;
            if s.get(*i) == Some(&b'=') {
                *i += 1;
                parse_bare_item::<VALIDATE>(s, i)?;
            }
        }
        Ok(Params { raw: &s[start..*i] })
    }
    #[inline(always)]
    fn parse_params_opt<'a, const VALIDATE: bool>(s: &'a [u8], i: &mut usize) -> Result<Params<'a>, SfvError> {
        if s.get(*i) == Some(&b';') {
            parse_params::<VALIDATE>(s, i)
        } else {
            Ok(Params::EMPTY)
        }
    }
    #[inline(never)]
    fn parse_inner_list<'a, const VALIDATE: bool>(s: &'a [u8], i: &mut usize) -> Result<InnerList<'a>, SfvError> {
        *i += 1;
        skip_sp(s, i);
        let inner_start = *i;
        if VALIDATE {
            while s.get(*i) != Some(&b')') {
                parse_bare_item::<true>(s, i)?;
                if s.get(*i) == Some(&b';') {
                    parse_params::<true>(s, i)?;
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
        } else {
            while *i < s.len() {
                while *i + 8 <= s.len() {
                    let w = crate::read_le_u64(s, *i);
                    let m = _swar::word_has_mask(w, b')') | _swar::word_has_mask(w, b'"');
                    if m != 0 {
                        *i += (m.trailing_zeros() >> 3) as usize;
                        break;
                    }
                    *i += 8;
                }
                if *i >= s.len() {
                    return Err(SfvError::InvalidSyntax);
                }
                match s[*i] {
                    b')' => break,
                    b'"' => {
                        *i = if *i > 0 && s[*i - 1] == b'%' { (crate::find_byte_from(s, *i + 1, b'"') + 1).min(s.len()) } else { _swar::scan_quoted_end(s, *i + 1).map_or(s.len(), |e| e + 1) };
                    }
                    _ => *i += 1,
                }
            }
            ensure!(s.get(*i) == Some(&b')'), SfvError::InvalidSyntax);
        }
        let inner = &s[inner_start..*i];
        *i += 1;
        Ok(InnerList { inner, params: parse_params_opt::<VALIDATE>(s, i)? })
    }
    #[inline]
    fn parse_member<'a, const VALIDATE: bool>(s: &'a [u8], i: &mut usize) -> Result<ListMember<'a>, SfvError> {
        if s.get(*i) == Some(&b'(') {
            Ok(ListMember::InnerList(parse_inner_list::<VALIDATE>(s, i)?))
        } else {
            let bare = parse_bare_item::<VALIDATE>(s, i)?;
            Ok(ListMember::Item(Item { bare, params: parse_params_opt::<VALIDATE>(s, i)? }))
        }
    }
    #[cfg(feature = "crypto")]
    #[inline]
    fn skip_trusted_dict_member(s: &[u8], mut i: usize) -> usize {
        while i < s.len() {
            while i + 8 <= s.len() {
                let w = crate::read_le_u64(s, i);
                let m = _swar::word_has_mask(w, b',') | _swar::word_has_mask(w, b'"');
                if m != 0 {
                    i += (m.trailing_zeros() >> 3) as usize;
                    break;
                }
                i += 8;
            }
            if i >= s.len() {
                return s.len();
            }
            match s[i] {
                b',' => return i,
                b'"' => {
                    i = if i > 0 && s[i - 1] == b'%' { (crate::find_byte_from(s, i + 1, b'"') + 1).min(s.len()) } else { _swar::scan_quoted_end(s, i + 1).map_or(s.len(), |e| e + 1) };
                }
                _ => i += 1,
            }
        }
        s.len()
    }
    #[cfg(feature = "crypto")]
    #[inline]
    pub(crate) fn find_dict_member_trusted<'a>(raw: &'a [u8], target: &[u8]) -> Option<(&'a [u8], ListMember<'a>)> {
        let (mut i, mut last) = (0usize, None::<(&'a [u8], usize, bool)>);
        skip_sp(raw, &mut i);
        while i < raw.len() {
            let key = parse_key::<false>(raw, &mut i).ok()?;
            let has_eq = raw.get(i) == Some(&b'=');
            let val_pos = if has_eq { i + 1 } else { i };
            if key == target {
                last = Some((key, val_pos, has_eq));
            }
            i = skip_trusted_dict_member(raw, val_pos);
            if i < raw.len() && raw[i] == b',' {
                i += 1;
                skip_ows(raw, &mut i);
            }
        }
        let (key, mut pos, has_eq) = last?;
        let member = if has_eq { parse_member::<false>(raw, &mut pos).ok()? } else { ListMember::Item(Item { bare: BareItem::Boolean(true), params: parse_params_opt::<false>(raw, &mut pos).ok()? }) };
        Some((key, member))
    }
    #[inline(always)]
    fn as_parsed_bare(bare: BareItem<'_>) -> BareItem<'_> {
        match bare {
            BareItem::String(s) => BareItem::RawString(s),
            other => other,
        }
    }
    #[inline(always)]
    fn write_wrapped<S: ByteSink + ?Sized>(pre: &[u8], body: &[u8], suf: u8, out: &mut S) -> Result<(), SfvError> {
        out.try_extend_from_slice(pre)?;
        out.try_extend_from_slice(body)?;
        Ok(out.try_push(suf)?)
    }
    #[inline]
    fn write_bare_item_impl<const TRUSTED: bool, S: ByteSink + ?Sized>(bare: BareItem<'_>, out: &mut S) -> Result<(), SfvError> {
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
    pub(crate) fn write_bare_item<S: ByteSink + ?Sized>(bare: BareItem<'_>, out: &mut S) -> Result<(), SfvError> {
        write_bare_item_impl::<false, S>(bare, out)
    }
    #[inline]
    fn write_param_kv<const TRUSTED: bool, S: ByteSink + ?Sized>(k: &[u8], v: BareItem<'_>, out: &mut S) -> Result<(), SfvError> {
        out.try_push(b';')?;
        out.try_extend_from_slice(k)?;
        if v != BareItem::Boolean(true) {
            out.try_push(b'=')?;
            write_bare_item_impl::<TRUSTED, S>(v, out)?;
        }
        Ok(())
    }
    #[inline]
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
    fn write_dedup_alloc<'a, V: Copy>(init: &[(&'a [u8], V)], rest: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, mut emit: impl FnMut(usize, &'a [u8], V) -> Result<(), SfvError>) -> Result<(), SfvError> {
        let (seed, mut entries) = (_swar::next_intmap_seed(), alloc::vec::Vec::with_capacity(init.len() * 2));
        entries.extend_from_slice(init);
        let mut tab = crate::arena::IndexTable::with_capacity(128, seed);
        for (idx, &(ek, _)) in entries.iter().enumerate() {
            let _ = tab.insert(crate::hash_bytes_wy::<false>(ek, seed), idx, |i| entries[i].0 == ek);
        }
        for item in rest {
            let (k, v) = item?;
            let h = crate::hash_bytes_wy::<false>(k, seed);
            match tab.insert(h, entries.len(), |idx| entries[idx].0 == k) {
                Ok(idx) => entries[idx].1 = v,
                Err(_) => entries.push((k, v)),
            }
        }
        for (idx, &(k, v)) in entries.iter().enumerate() {
            emit(idx, k, v)?;
        }
        Ok(())
    }
    type DedupSpillFn<'a, V> = fn(&[(&'a [u8], V)], (&'a [u8], V), &mut dyn Iterator<Item = Result<(&'a [u8], V), SfvError>>, V, &mut dyn FnMut(usize, &'a [u8], V) -> Result<(), SfvError>) -> Result<(), SfvError>;
    trait DedupIdx: Copy + Eq {
        const ZERO: Self;
        fn from_index(n: usize) -> Self;
        fn to_index(self) -> usize;
    }
    impl DedupIdx for u8 {
        const ZERO: Self = 0;
        #[inline(always)]
        fn from_index(n: usize) -> Self {
            n as u8
        }
        #[inline(always)]
        fn to_index(self) -> usize {
            self as usize
        }
    }
    #[cfg(not(feature = "alloc"))]
    impl DedupIdx for u16 {
        const ZERO: Self = 0;
        #[inline(always)]
        fn from_index(n: usize) -> Self {
            n as u16
        }
        #[inline(always)]
        fn to_index(self) -> usize {
            self as usize
        }
    }
    #[cold]
    #[inline(never)]
    fn dedup_stack_table<'a, T: DedupIdx, const CAP: usize, const TAB: usize, V: Copy>(
        seed: u64, init: &[(&'a [u8], V)], mut iter: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, default_v: V, mut emit: impl FnMut(usize, &'a [u8], V) -> Result<(), SfvError>, on_spill: DedupSpillFn<'a, V>,
    ) -> Result<(), SfvError> {
        let (mask, mut entries, mut tab, mut len, mut spill) = (TAB - 1, [(&[][..], default_v); CAP], [T::ZERO; TAB], 0usize, None);
        for item in init.iter().map(|&x| Ok(x)).chain(&mut iter) {
            let (k, v) = item?;
            let mut s = hash_key(k, seed) & mask;
            loop {
                let e = tab[s];
                if e == T::ZERO {
                    if len == CAP {
                        spill = Some((k, v));
                        break;
                    }
                    (entries[len], tab[s], len) = ((k, v), T::from_index(len + 1), len + 1);
                    break;
                }
                let idx = e.to_index() - 1;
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
            return on_spill(&entries, first, &mut iter, default_v, &mut emit);
        }
        for (idx, &(k, v)) in entries[..len].iter().enumerate() {
            emit(idx, k, v)?;
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn try_dedup_32<'a, V: Copy>(init: &[(&'a [u8], V)], iter: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, default_v: V, emit: impl FnMut(usize, &'a [u8], V) -> Result<(), SfvError>) -> Result<(), SfvError> {
        dedup_stack_table::<u8, 32, 64, V>(_swar::next_intmap_seed(), init, iter, default_v, emit, |entries, first, rest, dv, em| {
            #[cfg(feature = "alloc")]
            {
                let _ = dv;
                write_dedup_alloc(entries, core::iter::once(Ok(first)).chain(rest), em)
            }
            #[cfg(not(feature = "alloc"))]
            {
                dedup_stack_table::<u8, 64, 128, V>(_swar::next_intmap_seed(), entries, core::iter::once(Ok(first)).chain(rest), dv, em, |e64, f64, r64, dv64, em64| {
                    dedup_stack_table::<u16, 256, 512, V>(_swar::next_intmap_seed(), e64, core::iter::once(Ok(f64)).chain(r64), dv64, em64, |_, _, _, _, _| Err(SfvError::Overflow))
                })
            }
        })
    }
    #[inline]
    fn try_dedup_small<'a, V: Copy>(
        init: &[(&'a [u8], V)], mut iter: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, default_v: V, mut emit: impl FnMut(usize, &'a [u8], V) -> Result<(), SfvError>,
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
            return try_dedup_32(&entries, core::iter::once(Ok(first)).chain(iter), default_v, emit);
        }
        for (idx, &(k, v)) in entries[..len].iter().enumerate() {
            emit(idx, k, v)?;
        }
        Ok(())
    }
    #[inline]
    pub(crate) fn write_dedup_iter<'a, V: Copy>(mut iter: impl Iterator<Item = Result<(&'a [u8], V), SfvError>>, default_v: V, mut emit: impl FnMut(usize, &'a [u8], V) -> Result<(), SfvError>) -> Result<(), SfvError> {
        let Some(e0) = iter.next().transpose()? else {
            return Ok(());
        };
        let Some(e1) = iter.next().transpose()? else {
            return emit(0, e0.0, e0.1);
        };
        try_dedup_small(&[e0, e1], iter, default_v, emit)
    }
    #[inline]
    fn write_params<S: ByteSink + ?Sized>(params: &[ParamEntry<'_>], out: &mut S) -> Result<(), SfvError> {
        match params {
            [] => Ok(()),
            [p0] => {
                ensure!(is_valid_key(p0.0), SfvError::InvalidKey);
                write_param_kv::<false, S>(p0.0, p0.1, out)
            }
            _ => try_dedup_small(
                &[],
                params.iter().enumerate().map(|(i, &(k, _))| {
                    ensure!(is_valid_key(k), SfvError::InvalidKey);
                    Ok((k, i))
                }),
                0usize,
                |_, k, i| write_param_kv::<false, S>(k, params[i].1, out),
            ),
        }
    }
    #[inline]
    pub(crate) fn write_parsed_params<S: ByteSink + ?Sized>(params: &Params<'_>, out: &mut S) -> Result<(), SfvError> {
        if params.is_empty() {
            return Ok(());
        }
        write_dedup_iter(params.iter().map(|(k, v)| Ok((k, as_parsed_bare(v)))), BareItem::Boolean(true), |_, k, v| write_param_kv::<true, S>(k, v, out))
    }
    #[inline]
    fn write_inner_list_entries<S: ByteSink + ?Sized>(items: &[ItemEntry<'_>], params: &[ParamEntry<'_>], out: &mut S) -> Result<(), SfvError> {
        out.try_push(b'(')?;
        for (idx, &(bare, iparams)) in items.iter().enumerate() {
            if idx > 0 {
                out.try_push(b' ')?;
            }
            write_bare_item(bare, out)?;
            if !iparams.is_empty() {
                write_params(iparams, out)?;
            }
        }
        out.try_push(b')')?;
        if !params.is_empty() {
            write_params(params, out)?;
        }
        Ok(())
    }
    #[inline]
    fn write_member_entry<S: ByteSink + ?Sized>(m: MemberEntry<'_>, out: &mut S) -> Result<(), SfvError> {
        match m {
            MemberEntry::Item(bare, params) => {
                write_bare_item(bare, out)?;
                if !params.is_empty() {
                    write_params(params, out)?;
                }
                Ok(())
            }
            MemberEntry::InnerList(items, params) => write_inner_list_entries(items, params, out),
        }
    }
    impl<'a> Params<'a> {
        #[doc = "Empty parameter set."]
        pub const EMPTY: Self = Self { raw: b"" };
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
            let s = self.raw;
            if s.is_empty() {
                return None;
            }
            let (mut pos, mut found_val_pos) = (0usize, None::<Option<usize>>);
            while s.get(pos) == Some(&b';') {
                pos += 1;
                skip_sp(s, &mut pos);
                let k = parse_key::<false>(s, &mut pos).ok()?;
                if s.get(pos) == Some(&b'=') {
                    pos += 1;
                    if k == key {
                        found_val_pos = Some(Some(pos));
                    }
                    pos = match s.get(pos).copied() {
                        Some(b'"') => crate::_swar::scan_quoted_end(s, pos + 1).map_or(s.len(), |e| e + 1),
                        Some(b'%') if s.get(pos + 1) == Some(&b'"') => (crate::find_byte_from(s, pos + 2, b'"') + 1).min(s.len()),
                        _ => crate::find_byte_from(s, pos, b';'),
                    };
                } else if k == key {
                    found_val_pos = Some(None);
                }
            }
            match found_val_pos? {
                None => Some(BareItem::Boolean(true)),
                Some(mut vpos) => parse_bare_item::<false>(s, &mut vpos).ok(),
            }
        }
        #[doc = "Transactionally serializes these parsed parameters in canonical RFC 9651 form without double-escaping strings."]
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            if self.is_empty() {
                return Ok(0);
            }
            crate::sink::stage_atomic::<128, _>(&mut crate::sink::DynSinkRef(out), self.raw.len(), |s| write_parsed_params(self, s))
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
            InnerListIter { raw: self.inner, pos: 0 }
        }
        #[inline(never)]
        fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, SfvError> {
            crate::sink::stage_atomic::<128, _>(out, self.inner.len().saturating_add(self.params.raw.len()).saturating_add(2), |s| {
                s.try_push(b'(')?;
                for (idx, it) in self.iter().enumerate() {
                    if idx > 0 {
                        s.try_push(b' ')?;
                    }
                    write_bare_item_impl::<true, _>(as_parsed_bare(it.bare), s)?;
                    if !it.params.is_empty() {
                        write_parsed_params(&it.params, s)?;
                    }
                }
                s.try_push(b')')?;
                if !self.params.is_empty() {
                    write_parsed_params(&self.params, s)?;
                }
                Ok(())
            })
        }
        #[doc = "Transactionally serializes this parsed [`InnerList`] in canonical RFC 9651 form without double-escaping strings."]
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            self.encode_dyn(&mut crate::sink::DynSinkRef(out))
        }
    }
    impl<'a> Iterator for InnerListIter<'a> {
        type Item = Item<'a>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            skip_sp(self.raw, &mut self.pos);
            if self.pos >= self.raw.len() {
                return None;
            }
            Some(Item { bare: parse_bare_item::<false>(self.raw, &mut self.pos).ok()?, params: parse_params_opt::<false>(self.raw, &mut self.pos).ok()? })
        }
    }
    impl core::iter::FusedIterator for InnerListIter<'_> {}
    impl<'a> BareItem<'a> {
        #[doc = "Transactionally serializes this [`BareItem`] into `out`."]
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            write_atomic(&mut crate::sink::DynSinkRef(out), |s| write_bare_item(*self, s))
        }
        #[inline(always)]
        pub(crate) const fn as_bool(self) -> Option<bool> {
            match self {
                Self::Boolean(b) => Some(b),
                _ => None,
            }
        }
        #[inline(always)]
        pub(crate) const fn as_int(self) -> Option<i64> {
            match self {
                Self::Integer(v) => Some(v),
                _ => None,
            }
        }
        #[inline(always)]
        pub(crate) const fn as_nonneg_int(self) -> Option<i64> {
            match self {
                Self::Integer(v) if v >= 0 => Some(v),
                _ => None,
            }
        }
        #[inline(always)]
        pub(crate) const fn as_string(self) -> Option<&'a [u8]> {
            match self {
                Self::String(s) => Some(s),
                _ => None,
            }
        }
        #[inline(always)]
        pub(crate) const fn as_token(self) -> Option<&'a [u8]> {
            match self {
                Self::Token(t) => Some(t),
                _ => None,
            }
        }
        #[cfg(any(feature = "crypto", feature = "extensions"))]
        #[inline(always)]
        pub(crate) const fn as_byte_seq(self) -> Option<&'a [u8]> {
            match self {
                Self::ByteSequence(b) => Some(b),
                _ => None,
            }
        }
    }
    impl<'a> ListMember<'a> {
        #[inline(always)]
        pub(crate) const fn as_item(self) -> Option<Item<'a>> {
            match self {
                Self::Item(it) => Some(it),
                Self::InnerList(_) => None,
            }
        }
        #[inline(always)]
        pub(crate) const fn as_inner_list(self) -> Option<InnerList<'a>> {
            match self {
                Self::InnerList(il) => Some(il),
                Self::Item(_) => None,
            }
        }
        #[inline(always)]
        pub(crate) const fn as_bare(self) -> Option<BareItem<'a>> {
            match self {
                Self::Item(it) => Some(it.bare),
                Self::InnerList(_) => None,
            }
        }
    }
    #[inline]
    pub(crate) fn is_string_inner_list(list: InnerList<'_>) -> bool {
        list.iter().all(|item| matches!(item.bare, BareItem::String(_)))
    }
    #[cfg(any(feature = "crypto", feature = "extensions"))]
    #[inline]
    pub(crate) fn write_parsed_item<S: ByteSink + ?Sized>(item: &Item<'_>, out: &mut S) -> Result<(), SfvError> {
        write_bare_item(as_parsed_bare(item.bare), out)?;
        if !item.params.is_empty() {
            write_parsed_params(&item.params, out)?;
        }
        Ok(())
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
        fn encode_impl<const PARSED: bool>(&self, out: &mut dyn ByteSink) -> Result<usize, SfvError> {
            crate::sink::stage_atomic::<128, _>(out, 0, |s| {
                write_bare_item(if PARSED { as_parsed_bare(self.bare) } else { self.bare }, s)?;
                if !self.params.is_empty() {
                    write_parsed_params(&self.params, s)?;
                }
                Ok(())
            })
        }
        #[doc = "Transactionally serializes this [`Item`] (escaping [`BareItem::String`]) and its canonical parameters into `out`."]
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            self.encode_impl::<false>(&mut crate::sink::DynSinkRef(out))
        }
        #[doc = "Transactionally serializes a parsed [`Item`] in canonical RFC 9651 form without double-escaping [`BareItem::String`]."]
        #[inline]
        pub fn encode_parsed<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
            self.encode_impl::<true>(&mut crate::sink::DynSinkRef(out))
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
        const fn new(raw: &'a [u8], trusted: bool) -> Self {
            Self { raw, pos: 0, started: false, done: false, trusted }
        }
        #[inline]
        fn step<T>(&mut self, parse_one: impl FnOnce(&'a [u8], &mut usize, bool) -> Result<T, SfvError>) -> Option<Result<T, SfvError>> {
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
            let item = match parse_one(self.raw, &mut self.pos, self.trusted) {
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
            self.0.step(|raw, pos, trusted| if trusted { parse_member::<false>(raw, pos) } else { parse_member::<true>(raw, pos) })
        }
    }
    impl core::iter::FusedIterator for ListIter<'_> {}
    impl<'a> Iterator for DictIter<'a> {
        type Item = Result<(&'a [u8], ListMember<'a>), SfvError>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            self.0.step(|raw, pos, trusted| {
                let key = if trusted { parse_key::<false>(raw, pos)? } else { parse_key::<true>(raw, pos)? };
                Ok((
                    key,
                    if raw.get(*pos) == Some(&b'=') {
                        *pos += 1;
                        if trusted {
                            parse_member::<false>(raw, pos)?
                        } else {
                            parse_member::<true>(raw, pos)?
                        }
                    } else {
                        ListMember::Item(Item { bare: BareItem::Boolean(true), params: if trusted { parse_params_opt::<false>(raw, pos)? } else { parse_params_opt::<true>(raw, pos)? } })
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
        ListIter(SfvCursor::new(input, false))
    }
    #[cfg(feature = "crypto")]
    #[inline]
    pub(crate) const fn parse_list_trusted(input: &[u8]) -> ListIter<'_> {
        ListIter(SfvCursor::new(input, true))
    }
    #[doc = "Parses an RFC 9651 §4.2.2 Structured Field Dictionary into a zero-copy streaming [`DictIter`]."]
    #[inline]
    pub const fn parse_dict(input: &[u8]) -> DictIter<'_> {
        DictIter(SfvCursor::new(input, false))
    }
    #[cfg(feature = "crypto")]
    #[inline]
    pub(crate) const fn parse_dict_trusted(input: &[u8]) -> DictIter<'_> {
        DictIter(SfvCursor::new(input, true))
    }
    #[doc = "Unescapes a parsed [`BareItem::String`] slice (`\\\"` and `\\\\`) into `out` without heap allocation."]
    #[inline]
    pub fn unescape_string<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> Result<usize, SfvError> {
        write_atomic(out, |s| walk_raw_string(raw, true, SfvError::InvalidSyntax, |seg| Ok(s.try_extend_from_slice(seg)?)))
    }
    #[cfg(feature = "extensions")]
    #[inline]
    pub(crate) fn unescaped_string_len(raw: &[u8]) -> Result<usize, SfvError> {
        let mut len = 0usize;
        walk_raw_string(raw, true, SfvError::InvalidSyntax, |seg| {
            len += seg.len();
            Ok(())
        })?;
        Ok(len)
    }
    #[cfg(any(feature = "proto-h2-h3", feature = "extensions"))]
    #[inline]
    pub(crate) fn unescaped_string_eq(raw: &[u8], expected: &[u8]) -> Result<bool, SfvError> {
        let (mut rest, mut matched) = (expected, true);
        walk_raw_string(raw, true, SfvError::InvalidSyntax, |seg| {
            if matched {
                if let Some(tail) = rest.strip_prefix(seg) {
                    rest = tail;
                } else {
                    matched = false;
                }
            }
            Ok(())
        })?;
        Ok(matched && rest.is_empty())
    }
    #[inline]
    fn write_comma_items<T>(items: &[T], out: &mut dyn ByteSink, mut f: impl FnMut(&T, &mut crate::sink::StageSink<'_, 128>) -> Result<(), SfvError>) -> Result<usize, SfvError> {
        crate::sink::stage_atomic::<128, _>(out, items.len() * 8, |s| {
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
    fn write_dict_kv<S: ByteSink + ?Sized>(idx: usize, k: &[u8], m: MemberEntry<'_>, s: &mut S) -> Result<(), SfvError> {
        if idx > 0 {
            s.try_extend_from_slice(b", ")?;
        }
        s.try_extend_from_slice(k)?;
        match m {
            MemberEntry::Item(BareItem::Boolean(true), params) => {
                if !params.is_empty() {
                    write_params(params, s)?;
                }
                Ok(())
            }
            other => {
                s.try_push(b'=')?;
                write_member_entry(other, s)
            }
        }
    }
    #[doc = "Transactionally serializes RFC 9651 parameters into `out` (canonical form, omitting `=?1` for boolean `true`)."]
    #[inline]
    pub fn encode_params<S: ByteSink + ?Sized>(params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        if params.is_empty() {
            return Ok(0);
        }
        crate::sink::stage_atomic::<128, _>(&mut crate::sink::DynSinkRef(out), params.len() * 8, |s| write_params(params, s))
    }
    #[doc = "Transactionally serializes an RFC 9651 Item (`bare` + `params`) into `out`."]
    #[inline]
    pub fn encode_item<S: ByteSink + ?Sized>(bare: BareItem<'_>, params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        crate::sink::stage_atomic::<128, _>(&mut crate::sink::DynSinkRef(out), 0, |s| {
            write_bare_item(bare, s)?;
            if !params.is_empty() {
                write_params(params, s)?;
            }
            Ok(())
        })
    }
    #[doc = "Transactionally serializes an RFC 9651 Inner List into `out`."]
    #[inline]
    pub fn encode_inner_list<S: ByteSink + ?Sized>(items: &[ItemEntry<'_>], params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        crate::sink::stage_atomic::<128, _>(&mut crate::sink::DynSinkRef(out), items.len() * 8, |s| write_inner_list_entries(items, params, s))
    }
    #[doc = "Transactionally serializes an RFC 9651 List of items into `out`."]
    #[inline]
    pub fn encode_list<S: ByteSink + ?Sized>(items: &[ItemEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        write_comma_items(items, &mut crate::sink::DynSinkRef(out), |&(bare, params), s| {
            write_bare_item(bare, s)?;
            if !params.is_empty() {
                write_params(params, s)?;
            }
            Ok(())
        })
    }
    #[doc = "Transactionally serializes an RFC 9651 List of items and/or inner lists into `out`."]
    #[inline]
    pub fn encode_list_members<S: ByteSink + ?Sized>(members: &[MemberEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        write_comma_items(members, &mut crate::sink::DynSinkRef(out), |&m, s| write_member_entry(m, s))
    }
    #[inline]
    fn encode_dict_slice<T>(entries: &[T], out: &mut dyn ByteSink, get_kv: impl Fn(&T) -> (&[u8], MemberEntry<'_>)) -> Result<usize, SfvError> {
        crate::sink::stage_atomic::<128, _>(out, entries.len() * 12, |s| {
            write_dedup_iter(
                entries.iter().enumerate().map(|(i, e)| {
                    let k = get_kv(e).0;
                    ensure!(is_valid_key(k), SfvError::InvalidKey);
                    Ok((k, i))
                }),
                0usize,
                |idx, k, i| write_dict_kv(idx, k, get_kv(&entries[i]).1, s),
            )
        })
    }
    #[doc = "Transactionally serializes an RFC 9651 Dictionary of `(key, bare, params)` entries into `out` (deduplicating duplicate keys per RFC 9651 §3.2 last-write-wins)."]
    #[inline]
    pub fn encode_dict<S: ByteSink + ?Sized>(entries: &[DictEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        encode_dict_slice(entries, &mut crate::sink::DynSinkRef(out), |&(k, b, p)| (k, MemberEntry::Item(b, p)))
    }
    #[doc = "Transactionally serializes an RFC 9651 Dictionary supporting both items and inner lists into `out` (deduplicating duplicate keys per RFC 9651 §3.2 last-write-wins)."]
    #[inline]
    pub fn encode_dict_members<S: ByteSink + ?Sized>(entries: &[DictMemberEntry<'_>], out: &mut S) -> Result<usize, SfvError> {
        encode_dict_slice(entries, &mut crate::sink::DynSinkRef(out), |&(k, m)| (k, m))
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
    #[inline]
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
        let buf = [b'u', b'=', b'0' + self.urgency.min(7), b',', b' ', b'i'];
        let sl = match (self.urgency.min(7) != Self::DEFAULT.urgency, self.incremental) {
            (false, false) => &buf[..0],
            (true, false) => &buf[..3],
            (false, true) => &buf[5..6],
            (true, true) => &buf[..6],
        };
        if !sl.is_empty() {
            out.try_extend_from_slice(sl)?;
        }
        Ok(sl.len())
    }
}

/// Zero-copy parsed `Incremental` HTTP streaming hint (`draft-ietf-httpbis-incremental`).
///
/// Encoded as an RFC 9651 Structured Field Boolean (`?1` or `?0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Incremental {
    /// Whether the HTTP message can be processed or forwarded incrementally (`?1`).
    pub enabled: bool,
}

impl Incremental {
    /// Creates an [`Incremental`] header value.
    #[inline(always)]
    pub const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Parses an `Incremental` Structured Field Boolean header value.
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, sfv::SfvError> {
        let enabled = parse_sfv_bool_header(input)?;
        Ok(Self { enabled })
    }

    /// Encodes this [`Incremental`] header value (`?1` or `?0`) into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        encode_sfv_bool_header(self.enabled, out)
    }
}

/// Zero-copy parsed `Upload-Complete` header (`draft-ietf-httpbis-resumable-upload`).
///
/// Encoded as an RFC 9651 Structured Field Boolean (`?1` or `?0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UploadComplete {
    /// Whether the resumable upload is complete (`?1`) or more data will follow (`?0`).
    pub complete: bool,
}

impl UploadComplete {
    /// Creates an [`UploadComplete`] header value.
    #[inline(always)]
    pub const fn new(complete: bool) -> Self {
        Self { complete }
    }

    /// Parses an `Upload-Complete` Structured Field Boolean header value.
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, sfv::SfvError> {
        let complete = parse_sfv_bool_header(input)?;
        Ok(Self { complete })
    }

    /// Encodes this [`UploadComplete`] header value (`?1` or `?0`) into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        encode_sfv_bool_header(self.complete, out)
    }
}

/// Zero-copy parsed `Upload-Offset` header (`draft-ietf-httpbis-resumable-upload`).
///
/// Encoded as a non-negative RFC 9651 Structured Field Integer (`0..=999_999_999_999_999`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UploadOffset {
    /// Current byte offset of the resumable upload.
    pub offset: u64,
}

impl UploadOffset {
    /// Creates an [`UploadOffset`] header value.
    #[inline(always)]
    pub const fn new(offset: u64) -> Self {
        Self { offset }
    }

    /// Parses a non-negative `Upload-Offset` Structured Field Integer header value.
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, sfv::SfvError> {
        Ok(Self { offset: parse_sfv_nonneg_int(input)? })
    }

    /// Encodes this [`UploadOffset`] into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, sfv::SfvError> {
        encode_sfv_nonneg_int(self.offset, out)
    }
}

/// Zero-copy parsed `Upload-Length` header (`draft-ietf-httpbis-resumable-upload`).
///
/// Encoded as a non-negative RFC 9651 Structured Field Integer (`0..=999_999_999_999_999`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UploadLength {
    /// Total expected byte length of the resumable upload.
    pub length: u64,
}

impl UploadLength {
    /// Creates an [`UploadLength`] header value.
    #[inline(always)]
    pub const fn new(length: u64) -> Self {
        Self { length }
    }

    /// Parses a non-negative `Upload-Length` Structured Field Integer header value.
    #[inline]
    pub fn parse(input: &[u8]) -> Result<Self, sfv::SfvError> {
        Ok(Self { length: parse_sfv_nonneg_int(input)? })
    }

    /// Encodes this [`UploadLength`] into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, sfv::SfvError> {
        encode_sfv_nonneg_int(self.length, out)
    }
}

/// Zero-copy parsed `Upload-Limit` Structured Field Dictionary (`draft-ietf-httpbis-resumable-upload`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UploadLimit {
    /// Maximum total upload size in bytes (`max-size`).
    pub max_size: Option<u64>,
    /// Minimum total upload size in bytes (`min-size`).
    pub min_size: Option<u64>,
    /// Expiration timestamp in seconds (`expires`).
    pub expires: Option<u64>,
    /// Maximum single append chunk size in bytes (`max-append-size`).
    pub max_append_size: Option<u64>,
    /// Minimum single append chunk size in bytes (`min-append-size`).
    pub min_append_size: Option<u64>,
}

impl UploadLimit {
    /// Creates an empty [`UploadLimit`] with all fields unset.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { max_size: None, min_size: None, expires: None, max_append_size: None, min_append_size: None }
    }

    crate::const_setters! {
        /// Sets the `max-size` member.
        with_max_size(v: u64) => max_size = Some(v),
        /// Sets the `min-size` member.
        with_min_size(v: u64) => min_size = Some(v),
        /// Sets the `expires` member.
        with_expires(v: u64) => expires = Some(v),
        /// Sets the `max-append-size` member.
        with_max_append_size(v: u64) => max_append_size = Some(v),
        /// Sets the `min-append-size` member.
        with_min_append_size(v: u64) => min_append_size = Some(v),
    }

    /// Parses an `Upload-Limit` Structured Field Dictionary header value.
    pub fn parse(input: &[u8]) -> Result<Self, sfv::SfvError> {
        let s = crate::trim_ows(input);
        crate::ensure!(!s.is_empty(), sfv::SfvError::InvalidSyntax);
        let mut out = Self::new();
        for entry in sfv::parse_dict(s) {
            let (key, member) = entry?;
            let target = match key {
                b"max-size" => &mut out.max_size,
                b"min-size" => &mut out.min_size,
                b"expires" => &mut out.expires,
                b"max-append-size" => &mut out.max_append_size,
                b"min-append-size" => &mut out.min_append_size,
                _ => continue,
            };
            let n = member.as_bare().and_then(sfv::BareItem::as_int).ok_or(sfv::SfvError::InvalidValue)?;
            crate::ensure!(n >= 0, sfv::SfvError::NumberOutOfRange);
            *target = Some(n as u64);
        }
        Ok(out)
    }

    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, sfv::SfvError> {
        let fields: [(&[u8], Option<u64>); 5] =
            [(b"max-size", self.max_size), (b"min-size", self.min_size), (b"expires", self.expires), (b"max-append-size", self.max_append_size), (b"min-append-size", self.min_append_size)];
        crate::sink::stage_atomic::<128, _>(out, 64, |s| {
            let mut first = true;
            for (k, val) in fields {
                let Some(v) = val else {
                    continue;
                };
                crate::ensure!(v <= sfv::MAX_INT as u64, sfv::SfvError::NumberOutOfRange);
                if !first {
                    s.try_extend_from_slice(b", ")?;
                }
                first = false;
                s.try_extend_from_slice(k)?;
                s.try_push(b'=')?;
                crate::_swar::write_u64_sink(v, s)?;
            }
            Ok(())
        })
    }

    /// Transactionally encodes this [`UploadLimit`] dictionary into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, sfv::SfvError> {
        self.encode_dyn(&mut crate::sink::DynSinkRef(out))
    }
}

#[inline]
fn parse_sfv_bool_header(input: &[u8]) -> Result<bool, sfv::SfvError> {
    let s = crate::trim_ows(input);
    match s {
        b"?1" => return Ok(true),
        b"?0" => return Ok(false),
        b"" => return Err(sfv::SfvError::InvalidSyntax),
        _ => {}
    }
    sfv::parse_item(s)?.bare.as_bool().ok_or(sfv::SfvError::InvalidValue)
}

#[inline]
fn encode_sfv_bool_header<S: ByteSink + ?Sized>(val: bool, out: &mut S) -> Result<usize, SinkOverflow> {
    let bytes = if val { b"?1" } else { b"?0" };
    out.try_extend_from_slice(bytes)?;
    Ok(2)
}

#[inline]
fn parse_sfv_nonneg_int(input: &[u8]) -> Result<u64, sfv::SfvError> {
    let s = crate::trim_ows(input);
    crate::ensure!(!s.is_empty(), sfv::SfvError::InvalidSyntax);
    if s.len() <= 15 {
        let mut val = 0u64;
        let mut all_digits = true;
        for &b in s {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                all_digits = false;
                break;
            }
            val = val * 10 + d as u64;
        }
        if all_digits {
            return Ok(val);
        }
    }
    let n = sfv::parse_item(s)?.bare.as_int().ok_or(sfv::SfvError::InvalidValue)?;
    crate::ensure!(n >= 0, sfv::SfvError::NumberOutOfRange);
    Ok(n as u64)
}

#[inline]
fn encode_sfv_nonneg_int<S: ByteSink + ?Sized>(val: u64, out: &mut S) -> Result<usize, sfv::SfvError> {
    crate::ensure!(val <= sfv::MAX_INT as u64, sfv::SfvError::NumberOutOfRange);
    let mut buf = [0u8; 20];
    let n = crate::_swar::write_u64_slice(val, &mut buf).ok_or(sfv::SfvError::Overflow)?;
    out.try_extend_from_slice(&buf[..n])?;
    Ok(n)
}

crate::typed::impl_typed_headers! {
    Incremental => (crate::TypedHeaderName::Custom(b"incremental"), sfv::SfvError, SinkOverflow, Self::parse, Self::encode);
    UploadComplete => (crate::TypedHeaderName::Custom(b"upload-complete"), sfv::SfvError, SinkOverflow, Self::parse, Self::encode);
    UploadOffset => (crate::TypedHeaderName::Custom(b"upload-offset"), sfv::SfvError, sfv::SfvError, Self::parse, Self::encode);
    UploadLength => (crate::TypedHeaderName::Custom(b"upload-length"), sfv::SfvError, sfv::SfvError, Self::parse, Self::encode);
    UploadLimit => (crate::TypedHeaderName::Custom(b"upload-limit"), sfv::SfvError, sfv::SfvError, Self::parse, Self::encode);
}
