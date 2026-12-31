//! Zero-copy, `no_std`, allocation-free W3C Baggage (`baggage`) header parser, validator, and [`ByteSink`] encoder.
//!
//! Implements the W3C Baggage specification (`key=value[;prop[=val]]` comma-separated list members)
//! matching `opentelemetry-rust` and Envoy semantics without heap allocation.
//!
//! ```
//! use marbhttp_header_secure::baggage::{find_baggage, parse_baggage, Baggage, BaggageMember};
//! use marbhttp_header_secure::SliceSink;
//!
//! let mut it = parse_baggage(b"userId=alice, serverNode=DF%2028;prop1=val1;flag");
//! let m0 = it.next().unwrap().unwrap();
//! assert_eq!((m0.key, m0.value), (b"userId".as_slice(), b"alice".as_slice()));
//! let m1 = it.next().unwrap().unwrap();
//! assert_eq!(m1.get_property(b"prop1"), Some(Some(b"val1".as_slice())));
//! assert_eq!(m1.get_property(b"flag"), Some(None));
//!
//! assert_eq!(find_baggage(b"a=1, b=2", b"b").unwrap().unwrap().value, b"2");
//! let bag = Baggage::parse(b"k1=v1;p=1, k2=v2").unwrap();
//! let mut buf = [0u8; 32];
//! let mut sink = SliceSink::new(&mut buf);
//! bag.encode(&mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"k1=v1;p=1, k2=v2");
//! ```

use crate::{
    _swar, bail_if, chunk16, doc_err_enum, ensure, is_nonzero16, is_tchar, or16, read_le_u64, scan_all_16, sink::write_atomic, split_byte_swar, swar_bad_vchar8, trim_ows, ByteSink, StreamCursor, TypedHeader,
    TypedHeaderName,
};

doc_err_enum! {
    /// Error returned when parsing or encoding a W3C `baggage` header.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum BaggageError {
        Empty => "W3C `baggage` header value was empty.", "empty baggage header value";
        MissingEquals => "W3C `baggage` list member was missing `=`.", "missing '=' in baggage list member";
        InvalidKey => "W3C `baggage` member or property key violated RFC 9110 token syntax.", "invalid baggage key";
        InvalidValue => "W3C `baggage` value contained a forbidden octet (control, whitespace, `\"`, `,`, `;`, or `\\`).", "invalid baggage value";
        InvalidProperty => "W3C `baggage` member property violated W3C Baggage grammar.", "invalid baggage property";
        Overflow => "Destination [`ByteSink`] overflowed.", "baggage sink overflow";
    }
}

crate::impl_from_sink_overflow!(BaggageError => Overflow);

/// Returns `true` if `b` is a valid W3C Baggage `baggage-octet` (`%x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E`).
#[inline(always)]
pub const fn is_baggage_octet(b: u8) -> bool {
    b >= 0x21 && b <= 0x7e && !matches!(b, b'"' | b',' | b';' | b'\\')
}

#[inline(always)]
fn bad_baggage_16(c: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    for i in 0..16 {
        let b = c[i];
        r[i] = u8::from(b.wrapping_sub(0x21) > 0x5d) | u8::from(b == b'"') | u8::from(b == b',') | u8::from(b == b';') | u8::from(b == b'\\');
    }
    r
}

#[inline(always)]
fn bad_baggage_word8(w: u64) -> u64 {
    swar_bad_vchar8(w) | _swar::word_has_mask(w, b' ') | _swar::word_has_mask(w, b'"') | _swar::word_has_mask(w, b',') | _swar::word_has_mask(w, b';') | _swar::word_has_mask(w, b'\\')
}

/// Returns `true` if every byte in `val` is a valid W3C Baggage `baggage-octet`.
#[inline]
pub fn is_valid_baggage_value(val: &[u8]) -> bool {
    let len = val.len();
    if len >= 16 {
        if len <= 32 {
            !is_nonzero16(or16(bad_baggage_16(chunk16(val, 0)), bad_baggage_16(chunk16(val, len - 16))))
        } else {
            scan_all_16(val, bad_baggage_16)
        }
    } else if len >= 8 {
        (bad_baggage_word8(read_le_u64(val, 0)) | bad_baggage_word8(read_le_u64(val, len - 8))) == 0
    } else {
        val.iter().all(|&b| is_baggage_octet(b))
    }
}

/// A single validated property (`key` or `key=value`) attached to a [`BaggageMember`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BaggageProperty<'a> {
    /// Property key (RFC 9110 `token`).
    pub key: &'a [u8],
    /// Optional property value (`None` for bare flag properties like `;flag`, `Some(b"")` for `;k=`).
    pub value: Option<&'a [u8]>,
}

/// Zero-copy iterator over validated `;`-separated [`BaggageProperty`] entries on a [`BaggageMember`].
#[derive(Clone, Debug)]
pub struct BaggagePropertyIter<'a> {
    rem: &'a [u8],
}

impl<'a> Iterator for BaggagePropertyIter<'a> {
    type Item = BaggageProperty<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.is_empty() {
            return None;
        }
        let (seg, rest) = split_byte_swar(self.rem, b';');
        self.rem = rest.unwrap_or(b"");
        let seg = trim_ows(seg);
        match split_byte_swar(seg, b'=') {
            (k, Some(v)) => Some(BaggageProperty { key: trim_ows(k), value: Some(trim_ows(v)) }),
            (k, None) => Some(BaggageProperty { key: k, value: None }),
        }
    }
}

impl core::iter::FusedIterator for BaggagePropertyIter<'_> {}

/// Zero-copy validated W3C Baggage list member (`key=value[;prop[=val]]*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BaggageMember<'a> {
    /// Member key (RFC 9110 `token`).
    pub key: &'a [u8],
    /// Member value (`*baggage-octet`, percent-encoded on wire when needed).
    pub value: &'a [u8],
    raw_properties: &'a [u8],
}

impl<'a> BaggageMember<'a> {
    /// Creates a new [`BaggageMember`] without properties (validated on [`Self::encode`]).
    #[inline(always)]
    pub const fn new(key: &'a [u8], value: &'a [u8]) -> Self {
        Self { key, value, raw_properties: b"" }
    }

    /// Parses and validates a single W3C Baggage list member (without commas).
    pub fn parse(raw: &'a [u8]) -> Result<Self, BaggageError> {
        let s = trim_ows(raw);
        ensure!(!s.is_empty(), BaggageError::Empty);
        let (kv, raw_props) = match split_byte_swar(s, b';') {
            (head, Some(props)) => (head, props),
            (head, None) => (head, b"".as_slice()),
        };
        let (raw_key, raw_val) = match split_byte_swar(kv, b'=') {
            (k, Some(v)) => (k, v),
            (_, None) => return Err(BaggageError::MissingEquals),
        };
        let key = trim_ows(raw_key);
        let value = trim_ows(raw_val);
        ensure!(!key.is_empty() && is_tchar(key), BaggageError::InvalidKey);
        ensure!(is_valid_baggage_value(value), BaggageError::InvalidValue);
        if !raw_props.is_empty() {
            validate_properties(raw_props)?;
        } else if s.ends_with(b";") {
            return Err(BaggageError::InvalidProperty);
        }
        Ok(Self { key, value, raw_properties: raw_props })
    }

    /// Returns the raw `;`-separated properties slice (empty if no properties are attached).
    #[inline(always)]
    pub const fn raw_properties(&self) -> &'a [u8] {
        self.raw_properties
    }

    /// Returns `true` if this member has at least one property.
    #[inline(always)]
    pub const fn has_properties(&self) -> bool {
        !self.raw_properties.is_empty()
    }

    /// Returns a zero-copy iterator over all validated [`BaggageProperty`] items on this member.
    #[inline(always)]
    pub const fn properties(&self) -> BaggagePropertyIter<'a> {
        BaggagePropertyIter { rem: self.raw_properties }
    }

    /// Looks up the first property matching `key` (exact case-sensitive match per W3C Baggage).
    ///
    /// Returns `Some(Some(val))` for `key=val`, `Some(None)` for bare `key`, or `None` if absent.
    #[inline]
    pub fn get_property(&self, key: &[u8]) -> Option<Option<&'a [u8]>> {
        self.properties().find(|p| p.key == key).map(|p| p.value)
    }

    #[cold]
    #[inline(never)]
    fn encode_into_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, BaggageError> {
        write_atomic(out, |s| self.encode_into(s))
    }

    #[inline(never)]
    fn encode_into(&self, s: &mut dyn ByteSink) -> Result<(), BaggageError> {
        s.try_extend_from_slice(self.key)?;
        s.try_push(b'=')?;
        s.try_extend_from_slice(self.value)?;
        if !self.raw_properties.is_empty() {
            let mut rem = self.raw_properties;
            loop {
                let (seg, rest) = split_byte_swar(rem, b';');
                let prop = trim_ows(seg);
                ensure!(!prop.is_empty(), BaggageError::InvalidProperty);
                match split_byte_swar(prop, b'=') {
                    (k, Some(v)) => {
                        let key = trim_ows(k);
                        let val = trim_ows(v);
                        ensure!(!key.is_empty() && is_tchar(key), BaggageError::InvalidProperty);
                        ensure!(is_valid_baggage_value(val), BaggageError::InvalidProperty);
                        s.try_push(b';')?;
                        s.try_extend_from_slice(key)?;
                        s.try_push(b'=')?;
                        s.try_extend_from_slice(val)?;
                    }
                    (k, None) => {
                        ensure!(!k.is_empty() && is_tchar(k), BaggageError::InvalidProperty);
                        s.try_push(b';')?;
                        s.try_extend_from_slice(k)?;
                    }
                }
                match rest {
                    Some(r) => {
                        bail_if!(r.is_empty(), BaggageError::InvalidProperty);
                        rem = r;
                    }
                    None => break,
                }
            }
        }
        Ok(())
    }

    /// Validates and transactionally encodes this [`BaggageMember`] into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, BaggageError> {
        ensure!(!self.key.is_empty() && is_tchar(self.key), BaggageError::InvalidKey);
        ensure!(is_valid_baggage_value(self.value), BaggageError::InvalidValue);
        if self.raw_properties.is_empty() && !out.claim_is_zero_fill() {
            let total = self.key.len().checked_add(1).and_then(|n| n.checked_add(self.value.len())).ok_or(BaggageError::Overflow)?;
            if let Some(dst) = out.try_claim_slice(total) {
                let kl = self.key.len();
                dst[..kl].copy_from_slice(self.key);
                dst[kl] = b'=';
                dst[kl + 1..].copy_from_slice(self.value);
                return Ok(total);
            }
        }
        self.encode_into_dyn(&mut crate::sink::DynSinkRef(out))
    }
}

fn validate_properties(mut rem: &[u8]) -> Result<(), BaggageError> {
    loop {
        let (seg, rest) = split_byte_swar(rem, b';');
        let prop = trim_ows(seg);
        ensure!(!prop.is_empty(), BaggageError::InvalidProperty);
        match split_byte_swar(prop, b'=') {
            (k, Some(v)) => {
                let key = trim_ows(k);
                let val = trim_ows(v);
                ensure!(!key.is_empty() && is_tchar(key), BaggageError::InvalidProperty);
                ensure!(is_valid_baggage_value(val), BaggageError::InvalidProperty);
            }
            (k, None) => {
                ensure!(!k.is_empty() && is_tchar(k), BaggageError::InvalidProperty);
            }
        }
        match rest {
            Some(r) => {
                bail_if!(r.is_empty(), BaggageError::InvalidProperty);
                rem = r;
            }
            None => return Ok(()),
        }
    }
}

/// Zero-copy streaming iterator over comma-separated W3C Baggage list members.
#[derive(Clone, Debug)]
pub struct BaggageIter<'a>(StreamCursor<'a>);

impl<'a> Iterator for BaggageIter<'a> {
    type Item = Result<BaggageMember<'a>, BaggageError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.step(Some(BaggageError::Empty), |r| {
            let (seg, nx) = split_byte_swar(r, b',');
            let member = BaggageMember::parse(seg)?;
            Ok((member, nx))
        })
    }
}

impl core::iter::FusedIterator for BaggageIter<'_> {}

/// Parses a W3C `baggage` header value into a zero-copy streaming [`BaggageIter`].
#[inline(always)]
pub const fn parse_baggage(input: &[u8]) -> BaggageIter<'_> {
    BaggageIter(StreamCursor::new(input))
}

/// Validates all members in `input` and returns the last [`BaggageMember`] matching `key`
/// (last-wins deduplication semantics per W3C Baggage §3.2.1.3).
pub fn find_baggage<'a>(input: &'a [u8], key: &[u8]) -> Result<Option<BaggageMember<'a>>, BaggageError> {
    let mut found = None;
    for res in parse_baggage(input) {
        let m = res?;
        if m.key == key {
            found = Some(m);
        }
    }
    Ok(found)
}

#[cold]
#[inline(never)]
fn encode_baggage_dyn(members: &[BaggageMember<'_>], out: &mut dyn ByteSink) -> Result<usize, BaggageError> {
    write_atomic(out, |s| {
        for (i, m) in members.iter().enumerate() {
            if i > 0 {
                s.try_extend_from_slice(b", ")?;
            }
            m.encode_into(s)?;
        }
        Ok(())
    })
}

/// Transactionally validates and encodes a slice of [`BaggageMember`] entries into `out` as a comma-separated W3C `baggage` header value.
#[inline]
pub fn encode_baggage<S: ByteSink + ?Sized>(members: &[BaggageMember<'_>], out: &mut S) -> Result<usize, BaggageError> {
    ensure!(!members.is_empty(), BaggageError::Empty);
    let mut all_no_props = true;
    let mut total = 0usize;
    for (i, m) in members.iter().enumerate() {
        ensure!(!m.key.is_empty() && is_tchar(m.key), BaggageError::InvalidKey);
        ensure!(is_valid_baggage_value(m.value), BaggageError::InvalidValue);
        if m.raw_properties.is_empty() {
            if all_no_props {
                let add = usize::from(i > 0) * 2 + 1;
                total = total.checked_add(add).and_then(|n| n.checked_add(m.key.len())).and_then(|n| n.checked_add(m.value.len())).ok_or(BaggageError::Overflow)?;
            }
        } else {
            all_no_props = false;
        }
    }
    if all_no_props
        && !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let mut pos = 0usize;
        for (i, m) in members.iter().enumerate() {
            if i > 0 {
                dst[pos] = b',';
                dst[pos + 1] = b' ';
                pos += 2;
            }
            dst[pos..pos + m.key.len()].copy_from_slice(m.key);
            pos += m.key.len();
            dst[pos] = b'=';
            pos += 1;
            dst[pos..pos + m.value.len()].copy_from_slice(m.value);
            pos += m.value.len();
        }
        return Ok(total);
    }
    encode_baggage_dyn(members, &mut crate::sink::DynSinkRef(out))
}

#[cold]
#[inline(never)]
fn encode_member_with_props_dyn(key: &[u8], value: &[u8], properties: &[BaggageProperty<'_>], out: &mut dyn ByteSink) -> Result<usize, BaggageError> {
    write_atomic(out, |s| {
        s.try_extend_from_slice(key)?;
        s.try_push(b'=')?;
        s.try_extend_from_slice(value)?;
        for prop in properties {
            s.try_push(b';')?;
            s.try_extend_from_slice(prop.key)?;
            if let Some(v) = prop.value {
                s.try_push(b'=')?;
                s.try_extend_from_slice(v)?;
            }
        }
        Ok(())
    })
}

/// Transactionally validates and encodes a single `(key, value, properties)` member into `out`.
#[inline]
pub fn encode_baggage_member_with_properties<S: ByteSink + ?Sized>(key: &[u8], value: &[u8], properties: &[BaggageProperty<'_>], out: &mut S) -> Result<usize, BaggageError> {
    ensure!(!key.is_empty() && is_tchar(key), BaggageError::InvalidKey);
    ensure!(is_valid_baggage_value(value), BaggageError::InvalidValue);
    let mut total = key.len().checked_add(1).and_then(|n| n.checked_add(value.len())).ok_or(BaggageError::Overflow)?;
    for prop in properties {
        ensure!(!prop.key.is_empty() && is_tchar(prop.key), BaggageError::InvalidProperty);
        total = total.checked_add(1).and_then(|n| n.checked_add(prop.key.len())).ok_or(BaggageError::Overflow)?;
        if let Some(v) = prop.value {
            ensure!(is_valid_baggage_value(v), BaggageError::InvalidProperty);
            total = total.checked_add(1).and_then(|n| n.checked_add(v.len())).ok_or(BaggageError::Overflow)?;
        }
    }
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        let mut pos = 0usize;
        dst[..key.len()].copy_from_slice(key);
        pos += key.len();
        dst[pos] = b'=';
        pos += 1;
        dst[pos..pos + value.len()].copy_from_slice(value);
        pos += value.len();
        for prop in properties {
            dst[pos] = b';';
            pos += 1;
            dst[pos..pos + prop.key.len()].copy_from_slice(prop.key);
            pos += prop.key.len();
            if let Some(v) = prop.value {
                dst[pos] = b'=';
                pos += 1;
                dst[pos..pos + v.len()].copy_from_slice(v);
                pos += v.len();
            }
        }
        return Ok(total);
    }
    encode_member_with_props_dyn(key, value, properties, &mut crate::sink::DynSinkRef(out))
}

/// Zero-copy validated W3C `baggage` header wrapper implementing [`TypedHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Baggage<'a> {
    raw: &'a [u8],
    count: usize,
}

impl<'a> Baggage<'a> {
    /// Validates a complete W3C `baggage` header value in a single zero-allocation pass.
    pub fn parse(input: &'a [u8]) -> Result<Self, BaggageError> {
        let trimmed = trim_ows(input);
        ensure!(!trimmed.is_empty(), BaggageError::Empty);
        let mut count = 0usize;
        for res in parse_baggage(trimmed) {
            let _ = res?;
            count += 1;
        }
        Ok(Self { raw: trimmed, count })
    }

    /// Returns the number of list members in this `baggage` header.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if this `baggage` header contains zero members.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the validated raw header bytes.
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns a zero-copy iterator over all validated [`BaggageMember`] items.
    #[inline(always)]
    pub const fn iter(&self) -> BaggageIter<'a> {
        parse_baggage(self.raw)
    }

    /// Returns the last [`BaggageMember`] matching `key` (per W3C Baggage deduplication rules).
    #[inline]
    pub fn get(&self, key: &[u8]) -> Option<BaggageMember<'a>> {
        let mut found = None;
        for m in self.iter().flatten() {
            if m.key == key {
                found = Some(m);
            }
        }
        found
    }

    /// Transactionally encodes this validated `baggage` header into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, BaggageError> {
        ensure!(!self.raw.is_empty() && _swar::find_byte_swar(self.raw, b'\r').is_none() && _swar::find_byte_swar(self.raw, b'\n').is_none(), BaggageError::InvalidValue);
        write_atomic(out, |s| Ok(s.try_extend_from_slice(self.raw)?))
    }
}

impl<'a> TypedHeader<'a> for Baggage<'a> {
    type DecodeError = BaggageError;
    type EncodeError = BaggageError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"baggage");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}
