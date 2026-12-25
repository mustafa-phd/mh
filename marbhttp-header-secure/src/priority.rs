//! RFC 9651 Structured Field Values (`sfv`) and RFC 9218 §4 HTTP Extensible Priority parser and encoder.

use crate::{compact_items, doc_struct, impl_default, ByteSink, SinkOverflow};

/// Zero-allocation RFC 9651 Structured Field Values parser and [`ByteSink`] serializer.
pub mod sfv {
    use crate::{
        _swar, auth::ct_b64_val, codec::fast_hash_slice, compact_items, doc_enum, ensure, impl_error_display, read_le_u64, scan_all_16, scan_clean_quoted, sink::write_atomic, split_byte_swar, swar_bad_alnum8, swar_out8,
        write_i64_sink, write_u64_sink, ByteSink, SinkOverflow, TE_TOKEN_CHARS,
    };
    #[cfg(feature = "alloc")]
    use alloc::{vec, vec::Vec};

    const MAX_INT: i64 = 999_999_999_999_999;

    compact_items! {
        doc_enum! { /// Error returned when parsing or serializing an RFC 9651 Structured Field Value.
            #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum SfvError {
                InvalidSyntax => "Structured Field violated RFC 9651 syntax."; NumberOutOfRange => "Structured Field integer or decimal exceeded RFC 9651 range.";
                InvalidKey => "Structured Field key or parameter name was invalid."; InvalidValue => "Structured Field bare item value was invalid for serialization.";
                Overflow => "Destination [`ByteSink`] overflowed.";
            } }
        /// Zero-copy RFC 9651 §3.3 Bare Item.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum BareItem<'a> {
            #[doc = "RFC 9651 §3.3.1 Integer (`-999_999_999_999_999..=999_999_999_999_999`)."] Integer(i64),
            #[doc = "RFC 9651 §3.3.2 Decimal scaled by `1000` (thousandths, e.g. `1.5` => `1500`, `-0.25` => `-250`)."] Decimal(i64),
            #[doc = "RFC 9651 §3.3.3 String (borrowed raw bytes inside `\"...\"` when parsed; unescaped bytes when passed to [`encode_item`]/[`encode_list`]/[`encode_dict`])."] String(&'a [u8]),
            #[doc = "RFC 9651 §3.3.3 pre-escaped wire String bytes (emitted verbatim inside `\"...\"` without re-escaping)."] RawString(&'a [u8]),
            #[doc = "RFC 9651 §3.3.4 Token."] Token(&'a [u8]),
            #[doc = "RFC 9651 §3.3.5 Byte Sequence (borrowed base64 bytes inside `:...:`)."] ByteSequence(&'a [u8]),
            #[doc = "RFC 9651 §3.3.6 Boolean (`?0` / `?1`)."] Boolean(bool),
            #[doc = "RFC 9651 §3.3.7 Date (`@<integer>`)."] Date(i64),
            #[doc = "RFC 9651 §3.3.8 Display String (borrowed bytes inside `%\"...\"`)."] DisplayString(&'a [u8]),
        }
        #[doc = "Zero-copy RFC 9651 §3.1.2 Parameters slice (`;k=v;k2`)."] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct Params<'a>(&'a [u8]);
        #[doc = "Zero-copy iterator over validated [`Params`] `(key, BareItem)` entries."] #[derive(Clone, Debug)] pub struct ParamsIter<'a> { raw: &'a [u8], pos: usize }
        #[doc = "Zero-copy RFC 9651 §3.3 Item (`bare` item plus [`Params`])."] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct Item<'a> { #[doc = "Bare item value."] pub bare: BareItem<'a>, #[doc = "Associated parameters."] pub params: Params<'a> }
        #[doc = "Zero-copy RFC 9651 §3.1.1 Inner List (`(item1 item2);params`)."] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct InnerList<'a> { inner: &'a [u8], #[doc = "Parameters attached to the inner list."] pub params: Params<'a> }
        #[doc = "Zero-copy iterator over [`Item`] elements of an [`InnerList`]."] #[derive(Clone, Debug)] pub struct InnerListIter<'a> { raw: &'a [u8], pos: usize }
        #[doc = "Member of an RFC 9651 List or Dictionary value (either an [`Item`] or an [`InnerList`])."] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum ListMember<'a> { #[doc = "Single structured item with optional parameters."] Item(Item<'a>), #[doc = "Parenthesized inner list of items with optional parameters."] InnerList(InnerList<'a>) }
        #[derive(Clone, Debug)] struct SfvCursor<'a> { raw: &'a [u8], pos: usize, started: bool, done: bool }
        #[doc = "Zero-copy streaming iterator over RFC 9651 §3.1 List members."] #[derive(Clone, Debug)] pub struct ListIter<'a>(SfvCursor<'a>);
        #[doc = "Zero-copy streaming iterator over RFC 9651 §3.2 Dictionary `(key, ListMember)` entries."] #[derive(Clone, Debug)] pub struct DictIter<'a>(SfvCursor<'a>);
        #[doc = "Parameter `(key, value)` pair for RFC 9651 serialization."] pub type ParamEntry<'a> = (&'a [u8], BareItem<'a>);
        #[doc = "Item `(bare, params)` pair for RFC 9651 list and inner-list serialization."] pub type ItemEntry<'a> = (BareItem<'a>, &'a [ParamEntry<'a>]);
        #[doc = "Dictionary `(key, bare, params)` entry for RFC 9651 dictionary serialization."] pub type DictEntry<'a> = (&'a [u8], BareItem<'a>, &'a [ParamEntry<'a>]);
        #[doc = "Member entry for RFC 9651 List and Dictionary serialization supporting both items and inner lists."] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum MemberEntry<'a> { #[doc = "Single structured item `(bare, params)`."] Item(BareItem<'a>, &'a [ParamEntry<'a>]), #[doc = "Parenthesized inner list `(items, params)`."] InnerList(&'a [ItemEntry<'a>], &'a [ParamEntry<'a>]) }
        #[doc = "Dictionary `(key, member)` entry supporting both items and inner lists."] pub type DictMemberEntry<'a> = (&'a [u8], MemberEntry<'a>);
        const SFV_LUT: [u8; 256] = {
            let (mut t, mut i) = ([0u8; 256], 0usize);
            while i < 256 {
                let b = i as u8;
                t[i] = ((b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*')) as u8)
                    | (((TE_TOKEN_CHARS[i] || matches!(b, b':' | b'/')) as u8) << 1)
                    | (((b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')) as u8) << 2);
                i += 1;
            }
            t
        };
        impl_error_display!(SfvError {
            InvalidSyntax => "invalid RFC 9651 Structured Field syntax", NumberOutOfRange => "RFC 9651 number out of range",
            InvalidKey => "invalid RFC 9651 key", InvalidValue => "invalid RFC 9651 bare item value", Overflow => "Structured Field sink overflow",
        });
        impl From<SinkOverflow> for SfvError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::Overflow } }
        #[inline(always)] fn skip_sp(s: &[u8], i: &mut usize) { while *i < s.len() && s[*i] == b' ' { *i += 1; } }
        #[inline(always)] fn skip_ows(s: &[u8], i: &mut usize) { *i = crate::skip_ows(s, *i); }
        #[inline(always)] const fn swar_bad_key8(w: u64) -> u64 { (w | (swar_out8(w, b'a', b'z') & swar_out8(w, b'0', b'9') & !_swar::word_has_mask(w, b'-') & !_swar::word_has_mask(w, b'_'))) & 0x8080_8080_8080_8080 }
        #[inline(always)] fn bad_b64_16(c: &[u8; 16]) -> [u8; 16] { let mut r = [0u8; 16]; for i in 0..16 { let b = c[i]; r[i] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'+').min(b ^ b'/'); } r }
        #[inline(always)] fn is_key_start(b: u8) -> bool { b.is_ascii_lowercase() || b == b'*' }
        #[inline(always)] fn scan_key_end(s: &[u8], start: usize) -> Option<usize> {
            if !is_key_start(*s.get(start)?) { return None; }
            let mut i = start + 1;
            while i + 8 <= s.len() { let m = swar_bad_key8(read_le_u64(s, i)); if m != 0 { i += (m.trailing_zeros() >> 3) as usize; break; } i += 8; }
            while let Some(&b) = s.get(i) { if (SFV_LUT[b as usize] & 1) != 0 { i += 1; } else { break; } }
            Some(i)
        }
        #[inline(always)] fn scan_token_end(s: &[u8], start: usize) -> Option<usize> {
            let &b0 = s.get(start)?;
            if !(b0.is_ascii_alphabetic() || b0 == b'*') { return None; }
            let mut i = start + 1;
            while i + 8 <= s.len() { let m = swar_bad_alnum8(read_le_u64(s, i)); if m != 0 { i += (m.trailing_zeros() >> 3) as usize; break; } i += 8; }
            while let Some(&c) = s.get(i) { if (SFV_LUT[c as usize] & 2) != 0 { i += 1; } else { break; } }
            Some(i)
        }
        #[inline(always)] fn is_valid_key(k: &[u8]) -> bool { scan_key_end(k, 0) == Some(k.len()) }
        #[inline] fn is_valid_sfv_base64(b: &[u8]) -> bool {
            let len = b.len(); if len == 0 { return true; } else if !len.is_multiple_of(4) { return false; }
            let pad = usize::from(b[len - 1] == b'=') + usize::from(b[len - 2] == b'=');
            if pad == 1 && b[len - 2] == b'=' { return false; }
            let body = &b[..len - pad];
            if body.len() >= 16 { if !scan_all_16(body, bad_b64_16) { return false; } }
            else if body.iter().any(|&c| (SFV_LUT[c as usize] & 4) == 0) { return false; }
            if pad == 2 { (ct_b64_val(b[len - 3]).0 & 0x0F) == 0 } else if pad == 1 { (ct_b64_val(b[len - 2]).0 & 0x03) == 0 } else { true }
        }
        #[inline(always)] fn lower_hex_val(b: u8) -> Option<u8> { match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), _ => None } }
        #[inline] fn is_valid_display_string(s: &[u8]) -> bool {
            let (mut i, mut rem, mut lo, mut hi) = (0usize, 0u8, 0x80u8, 0xBFu8);
            while i < s.len() {
                let b = match s[i] {
                    b'%' => { let Some(&[h0, h1]) = s.get(i + 1..i + 3) else { return false }; let (Some(n0), Some(n1)) = (lower_hex_val(h0), lower_hex_val(h1)) else { return false }; i += 3; (n0 << 4) | n1 }
                    c if (0x20..=0x7e).contains(&c) && c != b'"' => { i += 1; c }
                    _ => return false,
                };
                if rem == 0 {
                    match b {
                        0x00..=0x7F => {} 0xC2..=0xDF => (rem, lo, hi) = (1, 0x80, 0xBF), 0xE0 => (rem, lo, hi) = (2, 0xA0, 0xBF),
                        0xE1..=0xEC | 0xEE..=0xEF => (rem, lo, hi) = (2, 0x80, 0xBF), 0xED => (rem, lo, hi) = (2, 0x80, 0x9F),
                        0xF0 => (rem, lo, hi) = (3, 0x90, 0xBF), 0xF1..=0xF3 => (rem, lo, hi) = (3, 0x80, 0xBF), 0xF4 => (rem, lo, hi) = (3, 0x80, 0x8F),
                        _ => return false,
                    }
                } else { if b < lo || b > hi { return false; } (rem, lo, hi) = (rem - 1, 0x80, 0xBF); }
            }
            rem == 0
        }
        #[inline] fn walk_raw_string<'a>(raw: &'a [u8], mut on_slice: impl FnMut(&'a [u8]) -> Result<(), SfvError>) -> Result<(), SfvError> {
            let mut i = 0usize;
            while i < raw.len() {
                let next = scan_clean_quoted(raw, i); if next > i { on_slice(&raw[i..next])?; }
                if next == raw.len() { break; }
                ensure!(raw[next] == b'\\', SfvError::InvalidSyntax);
                let &c = raw.get(next + 1).ok_or(SfvError::InvalidSyntax)?; ensure!(matches!(c, b'"' | b'\\'), SfvError::InvalidSyntax);
                on_slice(&raw[next + 1..next + 2])?; i = next + 2;
            }
            Ok(())
        }
        #[inline] fn is_valid_raw_string(s: &[u8]) -> bool { walk_raw_string(s, |_| Ok(())).is_ok() }
        #[inline] fn finish_member_delim(raw: &[u8], pos: &mut usize) -> Result<bool, SfvError> {
            let mut after_sp = *pos; skip_sp(raw, &mut after_sp);
            if after_sp == raw.len() { *pos = after_sp; return Ok(true); }
            skip_ows(raw, pos);
            ensure!(*pos < raw.len() && raw[*pos] == b',', SfvError::InvalidSyntax);
            *pos += 1; skip_ows(raw, pos); ensure!(*pos < raw.len(), SfvError::InvalidSyntax); Ok(false)
        }
        #[inline] fn parse_key<'a>(s: &'a [u8], i: &mut usize) -> Result<&'a [u8], SfvError> {
            let start = *i; ensure!(start < s.len(), SfvError::InvalidSyntax);
            let end = scan_key_end(s, start).ok_or(SfvError::InvalidKey)?;
            *i = end; Ok(&s[start..end])
        }
        fn parse_int_or_dec<'a>(s: &'a [u8], i: &mut usize, allow_dec: bool) -> Result<BareItem<'a>, SfvError> {
            let neg = s.get(*i) == Some(&b'-'); if neg { *i += 1; }
            let (mut val, mut int_digits) = (0i64, 0u8);
            while let Some(&b) = s.get(*i) {
                let d = b.wrapping_sub(b'0'); if d > 9 { break; }
                int_digits += 1; ensure!(int_digits <= 15, SfvError::NumberOutOfRange); (val, *i) = (val * 10 + d as i64, *i + 1);
            }
            ensure!(int_digits > 0, SfvError::InvalidSyntax);
            if s.get(*i) == Some(&b'.') {
                ensure!(allow_dec, SfvError::InvalidSyntax); ensure!(int_digits <= 12, SfvError::NumberOutOfRange); *i += 1;
                let (mut frac_val, mut frac) = (0i64, 0u8);
                while let Some(&b) = s.get(*i) {
                    let d = b.wrapping_sub(b'0'); if d > 9 { break; }
                    frac += 1; ensure!(frac <= 3, SfvError::InvalidSyntax); (frac_val, *i) = (frac_val * 10 + d as i64, *i + 1);
                }
                ensure!(frac > 0, SfvError::InvalidSyntax);
                let total = val * 1000 + frac_val * match frac { 1 => 100, 2 => 10, _ => 1 };
                return Ok(BareItem::Decimal(if neg { -total } else { total }));
            }
            Ok(BareItem::Integer(if neg { -val } else { val }))
        }
        fn parse_bare_item<'a>(s: &'a [u8], i: &mut usize) -> Result<BareItem<'a>, SfvError> {
            match *s.get(*i).ok_or(SfvError::InvalidSyntax)? {
                b'-' | b'0'..=b'9' => parse_int_or_dec(s, i, true),
                b'?' => { *i += 1; let res = match *s.get(*i).ok_or(SfvError::InvalidSyntax)? { b'0' => false, b'1' => true, _ => return Err(SfvError::InvalidSyntax) }; *i += 1; Ok(BareItem::Boolean(res)) }
                b'"' => {
                    *i += 1; let start = *i;
                    loop {
                        *i = scan_clean_quoted(s, *i);
                        match s.get(*i) {
                            Some(b'"') => { let out = &s[start..*i]; *i += 1; return Ok(BareItem::String(out)); }
                            Some(b'\\') => { *i += 1; ensure!(matches!(s.get(*i), Some(b'"' | b'\\')), SfvError::InvalidSyntax); *i += 1; }
                            _ => return Err(SfvError::InvalidSyntax),
                        }
                    }
                }
                b':' => {
                    *i += 1;
                    let (out, nx) = split_byte_swar(&s[*i..], b':');
                    ensure!(nx.is_some() && is_valid_sfv_base64(out), SfvError::InvalidSyntax);
                    *i += out.len() + 1;
                    Ok(BareItem::ByteSequence(out))
                }
                b'@' => { *i += 1; match parse_int_or_dec(s, i, false)? { BareItem::Integer(n) => Ok(BareItem::Date(n)), _ => Err(SfvError::InvalidSyntax) } }
                b'%' => {
                    *i += 1; ensure!(s.get(*i) == Some(&b'"'), SfvError::InvalidSyntax); *i += 1;
                    let (out, nx) = split_byte_swar(&s[*i..], b'"');
                    ensure!(nx.is_some() && is_valid_display_string(out), SfvError::InvalidSyntax);
                    *i += out.len() + 1;
                    Ok(BareItem::DisplayString(out))
                }
                b'A'..=b'Z' | b'a'..=b'z' | b'*' => {
                    let start = *i; let end = scan_token_end(s, start).ok_or(SfvError::InvalidSyntax)?;
                    *i = end; Ok(BareItem::Token(&s[start..end]))
                }
                _ => Err(SfvError::InvalidSyntax),
            }
        }
        fn parse_params<'a>(s: &'a [u8], i: &mut usize) -> Result<Params<'a>, SfvError> {
            let start = *i;
            while s.get(*i) == Some(&b';') { *i += 1; skip_sp(s, i); parse_key(s, i)?; if s.get(*i) == Some(&b'=') { *i += 1; parse_bare_item(s, i)?; } }
            Ok(Params(&s[start..*i]))
        }
        fn parse_inner_list<'a>(s: &'a [u8], i: &mut usize) -> Result<InnerList<'a>, SfvError> {
            *i += 1; skip_sp(s, i); let inner_start = *i;
            while s.get(*i) != Some(&b')') {
                parse_bare_item(s, i)?; if s.get(*i) == Some(&b';') { parse_params(s, i)?; }
                let mut sp = false; while s.get(*i) == Some(&b' ') { (*i, sp) = (*i + 1, true); }
                if s.get(*i) == Some(&b')') { break; }
                ensure!(sp, SfvError::InvalidSyntax);
            }
            let inner = &s[inner_start..*i]; *i += 1;
            Ok(InnerList { inner, params: if s.get(*i) == Some(&b';') { parse_params(s, i)? } else { Params::EMPTY } })
        }
        #[inline] fn parse_member<'a>(s: &'a [u8], i: &mut usize) -> Result<ListMember<'a>, SfvError> {
            if s.get(*i) == Some(&b'(') { Ok(ListMember::InnerList(parse_inner_list(s, i)?)) }
            else { let bare = parse_bare_item(s, i)?; Ok(ListMember::Item(Item { bare, params: if s.get(*i) == Some(&b';') { parse_params(s, i)? } else { Params::EMPTY } })) }
        }
        #[inline(always)] fn as_parsed_bare(bare: BareItem<'_>) -> BareItem<'_> {
            match bare { BareItem::String(s) => BareItem::RawString(s), other => other }
        }
        fn write_bare_item<S: ByteSink + ?Sized>(bare: BareItem<'_>, out: &mut S) -> Result<(), SfvError> {
            match bare {
                BareItem::Integer(n) => { ensure!((-MAX_INT..=MAX_INT).contains(&n), SfvError::NumberOutOfRange); write_i64_sink(n, out)?; }
                BareItem::Decimal(scaled) => {
                    ensure!((-MAX_INT..=MAX_INT).contains(&scaled), SfvError::NumberOutOfRange);
                    if scaled < 0 { out.try_push(b'-')?; }
                    let abs = scaled.unsigned_abs(); write_u64_sink(abs / 1000, out)?; out.try_push(b'.')?;
                    let f = (abs % 1000) as u16; let (d0, d1, d2) = ((f / 100) as u8, ((f / 10) % 10) as u8, (f % 10) as u8);
                    out.try_extend_from_slice(&[b'0' + d0, b'0' + d1, b'0' + d2][..if d2 != 0 { 3 } else if d1 != 0 { 2 } else { 1 }])?;
                }
                BareItem::String(s) => {
                    out.try_push(b'"')?;
                    let mut i = 0usize;
                    while i < s.len() {
                        let next = scan_clean_quoted(s, i); if next > i { out.try_extend_from_slice(&s[i..next])?; }
                        if next == s.len() { break; }
                        let b = s[next]; ensure!(b == b'"' || b == b'\\', SfvError::InvalidValue); out.try_extend_from_slice(&[b'\\', b])?; i = next + 1;
                    }
                    out.try_push(b'"')?;
                }
                BareItem::RawString(s) => { ensure!(is_valid_raw_string(s), SfvError::InvalidValue); out.try_push(b'"')?; out.try_extend_from_slice(s)?; out.try_push(b'"')?; }
                BareItem::Token(t) => { ensure!(scan_token_end(t, 0) == Some(t.len()), SfvError::InvalidValue); out.try_extend_from_slice(t)?; }
                BareItem::ByteSequence(b) => { ensure!(is_valid_sfv_base64(b), SfvError::InvalidValue); out.try_push(b':')?; out.try_extend_from_slice(b)?; out.try_push(b':')?; }
                BareItem::Boolean(b) => out.try_extend_from_slice(if b { b"?1" } else { b"?0" })?,
                BareItem::Date(n) => { ensure!((-MAX_INT..=MAX_INT).contains(&n), SfvError::NumberOutOfRange); out.try_push(b'@')?; write_i64_sink(n, out)?; }
                BareItem::DisplayString(s) => { ensure!(is_valid_display_string(s), SfvError::InvalidValue); out.try_extend_from_slice(b"%\"")?; out.try_extend_from_slice(s)?; out.try_push(b'"')?; }
            }
            Ok(())
        }
        #[inline] fn write_param_kv<S: ByteSink + ?Sized>(k: &[u8], v: BareItem<'_>, out: &mut S) -> Result<(), SfvError> {
            out.try_push(b';')?; out.try_extend_from_slice(k)?;
            if v != BareItem::Boolean(true) { out.try_push(b'=')?; write_bare_item(v, out)?; }
            Ok(())
        }
        #[cfg(feature = "alloc")] #[cold] #[inline(never)]
        fn write_dedup_params_alloc<'a, const PARSED: bool, S: ByteSink + ?Sized>(inline: &[(&'a [u8], BareItem<'a>); 32], mut cur: (&'a [u8], BareItem<'a>), mut iter: impl Iterator<Item = (&'a [u8], BareItem<'a>)>, out: &mut S) -> Result<(), SfvError> {
            let (mut entries, mut slots) = (Vec::with_capacity(64), vec![u32::MAX; 128]);
            entries.extend_from_slice(inline);
            let rehash = |e: &[(&[u8], BareItem<'_>)], s: &mut [u32]| { let m = s.len() - 1; for (i, &(k, _)) in e.iter().enumerate() { let mut p = (fast_hash_slice(k) as usize) & m; while s[p] != u32::MAX { p = (p + 1) & m; } s[p] = i as u32; } };
            rehash(&entries, &mut slots);
            loop {
                let (k, v) = cur; if !PARSED { ensure!(is_valid_key(k), SfvError::InvalidKey); }
                if (entries.len() + 1) * 2 > slots.len() { let n = slots.len() * 2; slots.clear(); slots.resize(n, u32::MAX); rehash(&entries, &mut slots); }
                let (mask, mut p) = (slots.len() - 1, (fast_hash_slice(k) as usize) & (slots.len() - 1));
                loop { let s = slots[p]; if s == u32::MAX { slots[p] = entries.len() as u32; entries.push((k, v)); break; } else if entries[s as usize].0 == k { entries[s as usize].1 = v; break; } p = (p + 1) & mask; }
                let Some(next) = iter.next() else { break }; cur = next;
            }
            for &(k, v) in &entries { write_param_kv(k, if PARSED { as_parsed_bare(v) } else { v }, out)?; } Ok(())
        }
        #[cfg(not(feature = "alloc"))] #[cold] #[inline(never)]
        fn write_dedup_params_nostd<'a, const PARSED: bool, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], BareItem<'a>)> + Clone>(orig: I, out: &mut S) -> Result<(), SfvError> {
            for (idx, (k, _)) in orig.clone().enumerate() {
                if !PARSED { ensure!(is_valid_key(k), SfvError::InvalidKey); } if orig.clone().take(idx).any(|(pk, _)| pk == k) { continue; }
                let last = orig.clone().skip(idx).fold(BareItem::Boolean(true), |acc, (pk, pv)| if pk == k { pv } else { acc });
                write_param_kv(k, if PARSED { as_parsed_bare(last) } else { last }, out)?;
            } Ok(())
        }
        fn write_dedup_params<'a, const PARSED: bool, S: ByteSink + ?Sized, I: Iterator<Item = (&'a [u8], BareItem<'a>)> + Clone>(mut iter: I, out: &mut S) -> Result<(), SfvError> {
            #[cfg(not(feature = "alloc"))] let orig = iter.clone();
            let Some((k0, v0)) = iter.next() else { return Ok(()) }; if !PARSED { ensure!(is_valid_key(k0), SfvError::InvalidKey); }
            let Some(mut cur) = iter.next() else { return write_param_kv(k0, if PARSED { as_parsed_bare(v0) } else { v0 }, out) };
            let (mut entries, mut slots, mut len) = ([(b"".as_slice(), BareItem::Boolean(true)); 32], [u8::MAX; 64], 1usize);
            entries[0] = (k0, v0); slots[(fast_hash_slice(k0) as usize) & 63] = 0;
            loop {
                let (k, v) = cur; if !PARSED { ensure!(is_valid_key(k), SfvError::InvalidKey); }
                let mut p = (fast_hash_slice(k) as usize) & 63;
                loop {
                    let s = slots[p];
                    if s == u8::MAX { if len == 32 { #[cfg(feature = "alloc")] return write_dedup_params_alloc::<PARSED, _>(&entries, (k, v), iter, out); #[cfg(not(feature = "alloc"))] return write_dedup_params_nostd::<PARSED, _, _>(orig, out); } slots[p] = len as u8; entries[len] = (k, v); len += 1; break; }
                    if entries[s as usize].0 == k { entries[s as usize].1 = v; break; } p = (p + 1) & 63;
                }
                let Some(next) = iter.next() else { break }; cur = next;
            }
            for &(k, v) in &entries[..len] { write_param_kv(k, if PARSED { as_parsed_bare(v) } else { v }, out)?; } Ok(())
        }
        fn write_params<S: ByteSink + ?Sized>(params: &[(&[u8], BareItem<'_>)], out: &mut S) -> Result<(), SfvError> { write_dedup_params::<false, _, _>(params.iter().copied(), out) }
        fn write_parsed_params<S: ByteSink + ?Sized>(params: Params<'_>, out: &mut S) -> Result<(), SfvError> { write_dedup_params::<true, _, _>(params.iter(), out) }
        fn write_inner_list_entries<S: ByteSink + ?Sized>(items: &[ItemEntry<'_>], params: &[ParamEntry<'_>], out: &mut S) -> Result<(), SfvError> {
            out.try_push(b'(')?;
            for (idx, &(bare, iparams)) in items.iter().enumerate() { if idx > 0 { out.try_push(b' ')?; } write_bare_item(bare, out)?; write_params(iparams, out)?; }
            out.try_push(b')')?; write_params(params, out)
        }
        fn write_member_entry<S: ByteSink + ?Sized>(m: MemberEntry<'_>, out: &mut S) -> Result<(), SfvError> {
            match m {
                MemberEntry::Item(bare, params) => { write_bare_item(bare, out)?; write_params(params, out) }
                MemberEntry::InnerList(items, params) => write_inner_list_entries(items, params, out),
            }
        }
        impl<'a> Params<'a> {
            #[doc = "Empty parameter set."] pub const EMPTY: Self = Self(b"");
            #[doc = "Returns the validated raw wire bytes of these parameters."] #[inline] pub const fn as_bytes(&self) -> &'a [u8] { self.0 }
            #[doc = "Returns `true` when no parameters are present."] #[inline] pub const fn is_empty(&self) -> bool { self.0.is_empty() }
            #[doc = "Returns a zero-copy iterator over `(key, BareItem)` parameters."] #[inline] pub const fn iter(&self) -> ParamsIter<'a> { ParamsIter { raw: self.0, pos: 0 } }
            #[doc = "Looks up `key`, returning the last value per RFC 9651 §3.1.2 overwrite rules."] #[inline] pub fn get(&self, key: &[u8]) -> Option<BareItem<'a>> { let mut found = None; for (k, v) in self.iter() { if k == key { found = Some(v); } } found }
            #[doc = "Transactionally serializes these parsed parameters in canonical RFC 9651 form without double-escaping strings."] #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> { write_atomic(out, |s| write_parsed_params(*self, s)) }
        }
        impl<'a> Iterator for ParamsIter<'a> {
            type Item = (&'a [u8], BareItem<'a>);
            #[inline] fn next(&mut self) -> Option<Self::Item> {
                if self.raw.get(self.pos) != Some(&b';') { return None; }
                self.pos += 1; skip_sp(self.raw, &mut self.pos);
                let key = parse_key(self.raw, &mut self.pos).ok()?;
                let val = if self.raw.get(self.pos) == Some(&b'=') { self.pos += 1; parse_bare_item(self.raw, &mut self.pos).ok()? } else { BareItem::Boolean(true) };
                Some((key, val))
            }
        }
        impl core::iter::FusedIterator for ParamsIter<'_> {}
        impl<'a> InnerList<'a> {
            #[doc = "Returns a zero-copy iterator over [`Item`] members of this inner list."] #[inline] pub const fn iter(&self) -> InnerListIter<'a> { InnerListIter { raw: self.inner, pos: 0 } }
            #[doc = "Transactionally serializes this parsed [`InnerList`] in canonical RFC 9651 form without double-escaping strings."] #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> {
                write_atomic(out, |s| {
                    s.try_push(b'(')?;
                    for (idx, it) in self.iter().enumerate() { if idx > 0 { s.try_push(b' ')?; } write_bare_item(as_parsed_bare(it.bare), s)?; write_parsed_params(it.params, s)?; }
                    s.try_push(b')')?; write_parsed_params(self.params, s)
                })
            }
        }
        impl<'a> Iterator for InnerListIter<'a> {
            type Item = Item<'a>;
            #[inline] fn next(&mut self) -> Option<Self::Item> {
                skip_sp(self.raw, &mut self.pos); if self.pos >= self.raw.len() { return None; }
                let bare = parse_bare_item(self.raw, &mut self.pos).ok()?;
                let params = if self.raw.get(self.pos) == Some(&b';') { parse_params(self.raw, &mut self.pos).ok()? } else { Params::EMPTY };
                Some(Item { bare, params })
            }
        }
        impl core::iter::FusedIterator for InnerListIter<'_> {}
        impl BareItem<'_> { #[doc = "Transactionally serializes this [`BareItem`] into `out`."] #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> { write_atomic(out, |s| write_bare_item(*self, s)) } }
        impl<'a> Item<'a> {
            #[doc = "Parses an RFC 9651 §4.2.3 Structured Field Item."] #[inline] pub fn parse(input: &'a [u8]) -> Result<Self, SfvError> {
                let mut i = 0usize; skip_sp(input, &mut i);
                let bare = parse_bare_item(input, &mut i)?;
                let params = if input.get(i) == Some(&b';') { parse_params(input, &mut i)? } else { Params::EMPTY };
                skip_sp(input, &mut i); ensure!(i == input.len(), SfvError::InvalidSyntax); Ok(Self { bare, params })
            }
            #[doc = "Transactionally serializes this [`Item`] (escaping [`BareItem::String`]) and its canonical parameters into `out`."] #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> { write_atomic(out, |s| { write_bare_item(self.bare, s)?; write_parsed_params(self.params, s) }) }
            #[doc = "Transactionally serializes a parsed [`Item`] in canonical RFC 9651 form without double-escaping [`BareItem::String`]."] #[inline] pub fn encode_parsed<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> { write_atomic(out, |s| { write_bare_item(as_parsed_bare(self.bare), s)?; write_parsed_params(self.params, s) }) }
        }
        impl ListMember<'_> { #[doc = "Transactionally serializes a parsed [`ListMember`] (item or inner list) in canonical RFC 9651 form without double-escaping strings."] #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SfvError> { match self { Self::Item(it) => it.encode_parsed(out), Self::InnerList(il) => il.encode(out) } } }
        impl<'a> SfvCursor<'a> {
            #[inline(always)] const fn new(raw: &'a [u8]) -> Self { Self { raw, pos: 0, started: false, done: false } }
            #[inline] fn step<T>(&mut self, allow_empty_tab: bool, parse_one: impl FnOnce(&'a [u8], &mut usize) -> Result<T, SfvError>) -> Option<Result<T, SfvError>> {
                if self.done { return None; }
                if !self.started {
                    self.started = true; skip_sp(self.raw, &mut self.pos);
                    if self.pos == self.raw.len() || (allow_empty_tab && self.raw[self.pos] == b'\t' && { let mut j = self.pos; skip_ows(self.raw, &mut j); j == self.raw.len() }) { self.done = true; return None; }
                }
                let item = match parse_one(self.raw, &mut self.pos) { Ok(v) => v, Err(e) => { self.done = true; return Some(Err(e)); } };
                match finish_member_delim(self.raw, &mut self.pos) { Ok(d) => { self.done = d; Some(Ok(item)) } Err(e) => { self.done = true; Some(Err(e)) } }
            }
        }
        impl<'a> Iterator for ListIter<'a> { type Item = Result<ListMember<'a>, SfvError>; #[inline] fn next(&mut self) -> Option<Self::Item> { self.0.step(true, parse_member) } }
        impl core::iter::FusedIterator for ListIter<'_> {}
        impl<'a> Iterator for DictIter<'a> {
            type Item = Result<(&'a [u8], ListMember<'a>), SfvError>;
            #[inline] fn next(&mut self) -> Option<Self::Item> {
                self.0.step(false, |raw, pos| {
                    let key = parse_key(raw, pos)?;
                    let member = if raw.get(*pos) == Some(&b'=') { *pos += 1; parse_member(raw, pos)? }
                    else { ListMember::Item(Item { bare: BareItem::Boolean(true), params: if raw.get(*pos) == Some(&b';') { parse_params(raw, pos)? } else { Params::EMPTY } }) };
                    Ok((key, member))
                })
            }
        }
        impl core::iter::FusedIterator for DictIter<'_> {}
        #[doc = "Parses an RFC 9651 §4.2.3 Structured Field Item."] #[inline] pub fn parse_item(input: &[u8]) -> Result<Item<'_>, SfvError> { Item::parse(input) }
        #[doc = "Parses an RFC 9651 §4.2.1 Structured Field List into a zero-copy streaming [`ListIter`]."] #[inline] pub const fn parse_list(input: &[u8]) -> ListIter<'_> { ListIter(SfvCursor::new(input)) }
        #[doc = "Parses an RFC 9651 §4.2.2 Structured Field Dictionary into a zero-copy streaming [`DictIter`]."] #[inline] pub const fn parse_dict(input: &[u8]) -> DictIter<'_> { DictIter(SfvCursor::new(input)) }
        #[doc = "Unescapes a parsed [`BareItem::String`] slice (`\\\"` and `\\\\`) into `out` without heap allocation."] pub fn unescape_string<S: ByteSink + ?Sized>(raw: &[u8], out: &mut S) -> Result<usize, SfvError> {
            write_atomic(out, |s| walk_raw_string(raw, |seg| Ok(s.try_extend_from_slice(seg)?)))
        }
        #[inline] fn write_comma_items<S: ByteSink + ?Sized, T>(items: &[T], out: &mut S, mut f: impl FnMut(&T, &mut S) -> Result<(), SfvError>) -> Result<usize, SfvError> {
            write_atomic(out, |s| { for (idx, item) in items.iter().enumerate() { if idx > 0 { s.try_extend_from_slice(b", ")?; } f(item, s)?; } Ok(()) })
        }
        #[inline] fn write_dict_kv<S: ByteSink + ?Sized>(k: &[u8], m: MemberEntry<'_>, s: &mut S) -> Result<(), SfvError> {
            ensure!(is_valid_key(k), SfvError::InvalidKey); s.try_extend_from_slice(k)?;
            match m { MemberEntry::Item(BareItem::Boolean(true), params) => write_params(params, s), other => { s.try_push(b'=')?; write_member_entry(other, s) } }
        }
        #[doc = "Transactionally serializes RFC 9651 parameters into `out` (canonical form, omitting `=?1` for boolean `true`)."] #[inline] pub fn encode_params<S: ByteSink + ?Sized>(params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> { write_atomic(out, |s| write_params(params, s)) }
        #[doc = "Transactionally serializes an RFC 9651 Item (`bare` + `params`) into `out`."] #[inline] pub fn encode_item<S: ByteSink + ?Sized>(bare: BareItem<'_>, params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> { write_atomic(out, |s| { write_bare_item(bare, s)?; write_params(params, s) }) }
        #[doc = "Transactionally serializes an RFC 9651 Inner List into `out`."] pub fn encode_inner_list<S: ByteSink + ?Sized>(items: &[ItemEntry<'_>], params: &[ParamEntry<'_>], out: &mut S) -> Result<usize, SfvError> { write_atomic(out, |s| write_inner_list_entries(items, params, s)) }
        #[doc = "Transactionally serializes an RFC 9651 List of items into `out`."] pub fn encode_list<S: ByteSink + ?Sized>(items: &[ItemEntry<'_>], out: &mut S) -> Result<usize, SfvError> { write_comma_items(items, out, |&(bare, params), s| { write_bare_item(bare, s)?; write_params(params, s) }) }
        #[doc = "Transactionally serializes an RFC 9651 List of items and/or inner lists into `out`."] pub fn encode_list_members<S: ByteSink + ?Sized>(members: &[MemberEntry<'_>], out: &mut S) -> Result<usize, SfvError> { write_comma_items(members, out, |&m, s| write_member_entry(m, s)) }
        #[doc = "Transactionally serializes an RFC 9651 Dictionary of `(key, bare, params)` entries into `out`."] pub fn encode_dict<S: ByteSink + ?Sized>(entries: &[DictEntry<'_>], out: &mut S) -> Result<usize, SfvError> { write_comma_items(entries, out, |&(k, bare, params), s| write_dict_kv(k, MemberEntry::Item(bare, params), s)) }
        #[doc = "Transactionally serializes an RFC 9651 Dictionary supporting both items and inner lists into `out`."] pub fn encode_dict_members<S: ByteSink + ?Sized>(entries: &[DictMemberEntry<'_>], out: &mut S) -> Result<usize, SfvError> { write_comma_items(entries, out, |&(k, m), s| write_dict_kv(k, m, s)) }
    }
}
compact_items! {
    doc_struct! { /// Canonical RFC 9218 §4 HTTP Extensible Priority parameters (`u` urgency `0..=7`, `i` incremental delivery).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub struct ExtensiblePriority {
            urgency: u8 => "Urgency level (`0` = highest, `7` = lowest, default `3`).";
            incremental: bool => "Whether response bytes can be processed incrementally (default `false`).";
        } }
    impl_default!(ExtensiblePriority => Self::DEFAULT);
    impl ExtensiblePriority {
        #[doc = "Default RFC 9218 priority (`urgency = 3`, `incremental = false`)."] pub const DEFAULT: Self = Self { urgency: 3, incremental: false };
        #[doc = "Creates a validated [`ExtensiblePriority`], clamping `urgency` to `0..=7`."] #[inline(always)] pub const fn new(urgency: u8, incremental: bool) -> Self { Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental } }
        #[cold] #[inline(never)] fn parse_into_slow(&mut self, input: &[u8]) -> Option<()> {
            for entry in sfv::parse_dict(input) {
                let (key, member) = entry.ok()?;
                if key == b"u" { self.urgency = match member { sfv::ListMember::Item(sfv::Item { bare: sfv::BareItem::Integer(n), .. }) if (0..=7).contains(&n) => n as u8, _ => Self::DEFAULT.urgency }; }
                else if key == b"i" { self.incremental = match member { sfv::ListMember::Item(sfv::Item { bare: sfv::BareItem::Boolean(b), .. }) => b, _ => Self::DEFAULT.incremental }; }
            }
            Some(())
        }
        #[inline(always)] fn parse_into(&mut self, input: &[u8]) -> Option<()> {
            match input {
                [] => Some(()), [b'i'] => { self.incremental = true; Some(()) }
                [b'u', b'=', d @ b'0'..=b'7'] => { self.urgency = d - b'0'; Some(()) }
                [b'u', b'=', d @ b'0'..=b'7', b',', b' ', b'i'] | [b'u', b'=', d @ b'0'..=b'7', b',', b'i']
                | [b'i', b',', b' ', b'u', b'=', d @ b'0'..=b'7'] | [b'i', b',', b'u', b'=', d @ b'0'..=b'7'] => { (self.urgency, self.incremental) = (d - b'0', true); Some(()) }
                [b'i', b'=', b'?', b @ (b'0' | b'1')] => { self.incremental = *b == b'1'; Some(()) }
                [b'u', b'=', d @ b'0'..=b'7', b',', b' ', b'i', b'=', b'?', b @ (b'0' | b'1')] => { (self.urgency, self.incremental) = (d - b'0', *b == b'1'); Some(()) }
                _ => self.parse_into_slow(input),
            }
        }
        #[doc = "Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload) in a single O(n) pass."] #[inline] pub fn parse(input: &[u8]) -> Option<Self> { let mut out = Self::DEFAULT; out.parse_into(input)?; Some(out) }
        #[doc = "Parses multiple `Priority` header field values in order per RFC 9110 §5.3 / RFC 9651 §4.2."] #[inline] pub fn parse_headers<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Option<Self> { let mut out = Self::DEFAULT; for v in values { out.parse_into(v)?; } Some(out) }
        #[doc = "Parses multiple `Priority` header field values in order, falling back to [`Self::DEFAULT`] if any value is malformed."] #[inline] pub fn parse_headers_or_default<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Self { Self::parse_headers(values).unwrap_or_default() }
        #[doc = "Alias for [`Self::parse`] matching HTTP/2 `StreamPriority::try_parse`."] #[inline] pub fn try_parse(input: &[u8]) -> Option<Self> { Self::parse(input) }
        #[doc = "Parses an RFC 9218 §4 priority value, falling back to [`Self::DEFAULT`] if `input` is malformed."] #[inline] pub fn parse_or_default(input: &[u8]) -> Self { Self::parse(input).unwrap_or_default() }
        #[doc = "Serializes this [`ExtensiblePriority`] into RFC 9218 Structured Fields wire bytes in `out` (omitting defaults)."] #[inline] pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> {
            let (u, mut buf) = (self.urgency.min(7), [0u8; 6]);
            let len = match (u != Self::DEFAULT.urgency, self.incremental) {
                (false, false) => 0, (true, false) => { buf[..3].copy_from_slice(&[b'u', b'=', b'0' + u]); 3 }
                (false, true) => { buf[0] = b'i'; 1 } (true, true) => { buf[..6].copy_from_slice(&[b'u', b'=', b'0' + u, b',', b' ', b'i']); 6 }
            };
            if len > 0 { out.try_extend_from_slice(&buf[..len])?; } Ok(len)
        }
    }
}
