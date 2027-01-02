//! Zero-copy, `no_std`-compatible RFC 9530 HTTP Digest headers (`Content-Digest`, `Repr-Digest`, `Want-Content-Digest`, `Want-Repr-Digest`) built directly on [`crate::sfv`].
//!
//! ```
//! use marbhttp_header_secure::digest::{ContentDigest, WantContentDigest};
//! use marbhttp_header_secure::TypedHeader;
//!
//! let cd = ContentDigest::parse(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:").unwrap();
//! assert_eq!(cd.get(b"sha-256"), Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice()));
//! let want = WantContentDigest::parse(b"sha-512=3, sha-256=10").unwrap();
//! assert_eq!((want.get(b"sha-512"), want.get(b"sha-256")), (Some(3), Some(10)));
//! assert_eq!(ContentDigest::NAME.as_bytes(), b"content-digest");
//! ```

use crate::sfv::{self, BareItem, ListMember, SfvError};
use crate::sink::{write_atomic, write_atomic_slice, write_separated};
use crate::{_swar, base64, ensure, skip_ows, ByteSink, SinkOverflow, TypedHeader, TypedHeaderName};
use core::fmt;
crate::doc_enum! {
    /// Error returned when parsing or encoding RFC 9530 digest headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum DigestError {
        Empty => "Digest header value was empty.";
        Sfv(SfvError) => "Underlying RFC 9651 Structured Field Value syntax or encoding error.";
        InvalidDigestValue => "`Content-Digest` / `Repr-Digest` dictionary member was not an SFV Byte Sequence (`:base64:`).";
        InvalidPreference => "`Want-Content-Digest` / `Want-Repr-Digest` preference was not an SFV integer in `0..=10`.";
        DeprecatedAlgorithm => "Digest header specified an RFC 9530 §5 deprecated or cryptographically weak hash algorithm.";
        Overflow => "Destination [`ByteSink`] overflowed.";
    }
}
impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Empty => f.write_str("empty RFC 9530 digest header"),
            Self::Sfv(e) => fmt::Display::fmt(&e, f),
            Self::InvalidDigestValue => f.write_str("RFC 9530 digest member must be an SFV byte sequence"),
            Self::InvalidPreference => f.write_str("RFC 9530 digest preference must be an integer in 0..=10"),
            Self::DeprecatedAlgorithm => f.write_str("RFC 9530 deprecated or weak digest algorithm rejected"),
            Self::Overflow => f.write_str("RFC 9530 digest sink overflow"),
        }
    }
}
/// Returns `true` if `algorithm` is a deprecated or weak digest algorithm per RFC 9530 §5 (`md5`, `sha`, `unixsum`, `unixcksum`, `adler32`, `crc32c`).
#[inline]
pub fn is_deprecated_algorithm(algorithm: &[u8]) -> bool {
    let Some(&first) = algorithm.first() else {
        return false;
    };
    match (algorithm.len(), first) {
        (3, b'm') => algorithm == b"md5",
        (3, b's') => algorithm == b"sha",
        (6, b'c') => algorithm == b"crc32c",
        (7, b'a') => algorithm == b"adler32",
        (7, b'u') => algorithm == b"unixsum",
        (9, b'u') => algorithm == b"unixcksum",
        _ => false,
    }
}
impl core::error::Error for DigestError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Sfv(e) => Some(e),
            _ => None,
        }
    }
}
crate::impl_from!(SfvError => DigestError: |e| if matches!(e, SfvError::Overflow) { Self::Overflow } else { Self::Sfv(e) });
crate::impl_from_sink_overflow!(DigestError => Overflow);
crate::doc_struct! {
    /// Single parsed or constructed RFC 9530 digest dictionary entry (`algorithm=:base64:`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct DigestEntry<'a> {
        algorithm: &'a [u8] => "Hash algorithm SFV key (e.g. `b\"sha-256\"`, `b\"sha-512\"`).";
        value: &'a [u8] => "Base64-encoded digest bytes (without surrounding `:` delimiters).";
    }
}
crate::doc_struct! {
    /// Single parsed or constructed RFC 9530 digest preference entry (`algorithm=0..=10`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct DigestPreference<'a> {
        algorithm: &'a [u8] => "Hash algorithm SFV key (e.g. `b\"sha-256\"`, `b\"sha-512\"`).";
        weight: u8 => "Preference weight in `0..=10`.";
    }
}
#[inline]
fn advance_past_dict_member(s: &[u8], i: usize) -> &[u8] {
    let j = skip_ows(s, i);
    crate::ret_if!(j >= s.len(), b"");
    crate::ret_if!(s[j] == b',', &s[j + 1..]);
    match _swar::scan_comma_outside_quotes(s, j) {
        Some(comma) if comma < s.len() => &s[comma + 1..],
        _ => b"",
    }
}
#[inline]
fn next_dict_key<'a>(rest: &mut &'a [u8]) -> Option<(&'a [u8], &'a [u8], usize)> {
    let s = *rest;
    let i = skip_ows(s, 0);
    if i >= s.len() {
        *rest = b"";
        return None;
    }
    let eq = _swar::find_byte_from_swar(s, i, b'=')?;
    Some((s, &s[i..eq], eq))
}
/// Zero-copy fused iterator over validated [`DigestEntry`] items in a `Content-Digest` or `Repr-Digest` header.
#[derive(Clone, Debug)]
pub struct DigestIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for DigestIter<'a> {
    type Item = DigestEntry<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (s, algorithm, eq) = next_dict_key(&mut self.rest)?;
        let vstart = eq + 2;
        let vend = _swar::find_byte_from_swar(s, vstart, b':')?;
        self.rest = advance_past_dict_member(s, vend + 1);
        Some(DigestEntry { algorithm, value: &s[vstart..vend] })
    }
}
impl core::iter::FusedIterator for DigestIter<'_> {}
/// Zero-copy fused iterator over validated [`DigestPreference`] items in a `Want-Content-Digest` or `Want-Repr-Digest` header.
#[derive(Clone, Debug)]
pub struct WantDigestIter<'a> {
    rest: &'a [u8],
}
impl<'a> Iterator for WantDigestIter<'a> {
    type Item = DigestPreference<'a>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (s, algorithm, eq) = next_dict_key(&mut self.rest)?;
        let (mut p, mut weight) = (eq + 1 + usize::from(s.get(eq + 1) == Some(&b'-')), 0u8);
        let dstart = p;
        while let Some(&b) = s.get(p) {
            let d = b.wrapping_sub(b'0');
            crate::brk_if!(d > 9);
            weight = weight.saturating_mul(10).saturating_add(d);
            p += 1;
        }
        crate::ret_if!(p == dstart, None);
        self.rest = advance_past_dict_member(s, p);
        Some(DigestPreference { algorithm, weight })
    }
}
impl core::iter::FusedIterator for WantDigestIter<'_> {}
#[cold]
#[inline(never)]
fn validate_dict_with<const STRICT: bool>(
    input: &[u8], start_off: usize, init_count: usize, init_deprecated: bool, check: fn(BareItem<'_>) -> bool, strict_ok: fn(&[u8], BareItem<'_>) -> bool, err: DigestError,
) -> Result<(), DigestError> {
    let (mut count, mut deprecated) = (init_count, init_deprecated);
    for member in sfv::parse_dict(&input[start_off..]) {
        let (key, val) = member?;
        match val {
            ListMember::Item(item) if check(item.bare) => {
                if STRICT && !strict_ok(key, item.bare) {
                    deprecated = true;
                }
                count += 1;
            }
            _ => return Err(err),
        }
    }
    ensure!(count > 0, DigestError::Empty);
    ensure!(!deprecated, DigestError::DeprecatedAlgorithm);
    Ok(())
}
#[inline(always)]
fn scan_sfv_key_eq(input: &[u8], i: usize) -> Option<usize> {
    let end = sfv::scan_key_end(input, i)?;
    (input.get(end) == Some(&b'=')).then_some(end)
}
#[inline]
fn encode_digest_list_dyn<T>(items: &[T], est: impl Fn(&T) -> usize, emit: impl FnMut(&T, &mut dyn ByteSink) -> Result<(), DigestError>, out: &mut dyn ByteSink) -> Result<usize, DigestError> {
    ensure!(!items.is_empty(), DigestError::Empty);
    if out.is_unbounded() {
        out.reserve(items.iter().map(est).sum());
    }
    write_atomic(out, |s| write_separated(s, items, b", ", emit))
}
#[inline]
fn validate_dict_fast<const STRICT: bool>(input: &[u8], parse_val: impl Fn(&[u8], usize, usize) -> Option<(usize, bool)>) -> Result<Result<(), DigestError>, (usize, usize, bool)> {
    let (len, mut i) = (input.len(), 0usize);
    while i < len && input[i] == b' ' {
        i += 1;
    }
    crate::ret_if!(i >= len, Err((0, 0, false)));
    let (mut count, mut deprecated) = (0usize, false);
    loop {
        let member_start = i;
        let Some(eq) = scan_sfv_key_eq(input, i) else {
            return Err((member_start, count, deprecated));
        };
        let Some((next_i, check_dep)) = parse_val(input, i, eq) else {
            return Err((member_start, count, deprecated));
        };
        let member_dep = STRICT && !deprecated && check_dep && is_deprecated_algorithm(&input[i..eq]);
        i = next_i;
        if i == len {
            return Ok(if deprecated || member_dep { Err(DigestError::DeprecatedAlgorithm) } else { Ok(()) });
        }
        if input[i] != b',' {
            while i < len && input[i] == b' ' {
                i += 1;
            }
            if i == len {
                return Ok(if deprecated || member_dep { Err(DigestError::DeprecatedAlgorithm) } else { Ok(()) });
            }
            return Err((member_start, count, deprecated));
        }
        count += 1;
        deprecated |= member_dep;
        i = skip_ows(input, i + 1);
        crate::ret_if!(i >= len, Err((member_start, count - 1, deprecated)));
    }
}
#[inline]
fn validate_digest_dict<const STRICT: bool>(input: &[u8]) -> Result<(), DigestError> {
    match validate_dict_fast::<STRICT>(input, |s, _, eq| {
        (s.get(eq + 1) == Some(&b':')).then_some(())?;
        let vstart = eq + 2;
        let vend = _swar::find_byte_from_swar(s, vstart, b':')?;
        base64::is_valid_standard(&s[vstart..vend], true).then_some((vend + 1, true))
    }) {
        Ok(res) => res,
        Err((start, count, dep)) => validate_dict_with::<STRICT>(input, start, count, dep, |b| matches!(b, BareItem::ByteSequence(_)), |k, _| !is_deprecated_algorithm(k), DigestError::InvalidDigestValue),
    }
}
#[inline]
fn validate_want_digest_dict<const STRICT: bool>(input: &[u8]) -> Result<(), DigestError> {
    match validate_dict_fast::<STRICT>(input, |s, _, eq| {
        let p = eq + 1;
        let &d0 = s.get(p)?;
        d0.is_ascii_digit().then_some(())?;
        let (mut next, mut is_zero) = (p + 1, d0 == b'0');
        if next < s.len() && s[next].is_ascii_digit() {
            (d0 == b'1' && s[next] == b'0').then_some(())?;
            is_zero = false;
            next += 1;
        }
        Some((next, !is_zero))
    }) {
        Ok(res) => res,
        Err((start, count, dep)) => validate_dict_with::<STRICT>(
            input,
            start,
            count,
            dep,
            |b| matches!(b, BareItem::Integer(w) if (0..=10).contains(&w)),
            |k, b| matches!(b, BareItem::Integer(0)) || !is_deprecated_algorithm(k),
            DigestError::InvalidPreference,
        ),
    }
}
macro_rules! def_digest_dict_header {
    ($(#[$m:meta])* pub struct $ty:ident ($hdr_name:literal, $validate:ident, $iter:ident, $val_ty:ty, $field:ident);) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $ty<'a> {
            raw: &'a [u8],
        }
        impl<'a> $ty<'a> {
            /// Parses and validates this RFC 9530 dictionary header in a single pass.
            #[inline]
            pub fn parse(input: &'a [u8]) -> Result<Self, DigestError> {
                $validate::<false>(input)?;
                Ok(Self { raw: input })
            }
            /// Parses this header in a single pass and rejects RFC 9530 §5 deprecated/weak hash algorithms.
            #[inline]
            pub fn parse_strict(input: &'a [u8]) -> Result<Self, DigestError> {
                $validate::<true>(input)?;
                Ok(Self { raw: input })
            }
            crate::pub_getters! {
                #[inline(always)] const as_bytes(&self) -> &'a [u8] => self.raw, "Returns the validated raw wire bytes of this header.";
                #[inline(always)] const iter(&self) -> $iter<'a> => $iter { rest: self.raw }, "Returns a zero-copy fused iterator over the validated dictionary entries.";
            }
            /// Looks up `algorithm`, returning the last matching value per RFC 9651 §3.2 dictionary rules.
            #[inline]
            pub fn get(&self, algorithm: &[u8]) -> Option<$val_ty> {
                let mut found = None;
                for entry in self.iter() {
                    if entry.algorithm == algorithm {
                        found = Some(entry.$field);
                    }
                }
                found
            }
            #[doc = "Transactionally encodes the validated wire bytes into `out`."]
#[inline]
pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
write_atomic_slice(out, self.raw)
}
        }
        impl<'a> TypedHeader<'a> for $ty<'a> {
            type DecodeError = DigestError;
            type EncodeError = SinkOverflow;
            const NAME: TypedHeaderName = TypedHeaderName::Custom($hdr_name);
            #[inline]
            fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
                Self::parse(value)
            }
            #[inline]
            fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
                Self::encode(self, out)
            }
        }
    };
}
def_digest_dict_header! {
    /// Zero-copy validated RFC 9530 §2 `Content-Digest` header value.
    pub struct ContentDigest (b"content-digest", validate_digest_dict, DigestIter, &'a [u8], value);
}
def_digest_dict_header! {
    /// Zero-copy validated RFC 9530 §3 `Repr-Digest` header value.
    pub struct ReprDigest (b"repr-digest", validate_digest_dict, DigestIter, &'a [u8], value);
}
def_digest_dict_header! {
    /// Zero-copy validated `Unencoded-Digest` header value (digest of the unencoded content before `Content-Encoding`).
    ///
    /// ```
    /// use marbhttp_header_secure::digest::{DigestError, UnencodedDigest}; use marbhttp_header_secure::TypedHeader;
    ///
    /// let ud = UnencodedDigest::parse_strict(b"sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:").unwrap();
    /// assert_eq!(ud.get(b"sha-256"), Some(b"X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=".as_slice())); assert_eq!(UnencodedDigest::NAME.as_bytes(), b"unencoded-digest");
    /// assert_eq!(UnencodedDigest::parse_strict(b"md5=:XrY7u+Ae7tCTyyK7j1rNww==:"), Err(DigestError::DeprecatedAlgorithm));
    /// ```
    pub struct UnencodedDigest (b"unencoded-digest", validate_digest_dict, DigestIter, &'a [u8], value);
}
def_digest_dict_header! {
    /// Zero-copy validated RFC 9530 §4 `Want-Content-Digest` header value.
    pub struct WantContentDigest (b"want-content-digest", validate_want_digest_dict, WantDigestIter, u8, weight);
}
def_digest_dict_header! {
    /// Zero-copy validated RFC 9530 §4 `Want-Repr-Digest` header value.
    pub struct WantReprDigest (b"want-repr-digest", validate_want_digest_dict, WantDigestIter, u8, weight);
}
def_digest_dict_header! {
    /// Zero-copy validated `Want-Unencoded-Digest` preference header value.
    ///
    /// ```
    /// use marbhttp_header_secure::digest::WantUnencodedDigest; use marbhttp_header_secure::TypedHeader;
    ///
    /// let want = WantUnencodedDigest::parse_strict(b"sha-256=10, md5=0").unwrap(); assert_eq!((want.get(b"sha-256"), want.get(b"md5")), (Some(10), Some(0)));
    /// assert_eq!(WantUnencodedDigest::NAME.as_bytes(), b"want-unencoded-digest");
    /// ```
    pub struct WantUnencodedDigest (b"want-unencoded-digest", validate_want_digest_dict, WantDigestIter, u8, weight);
}
#[inline(never)]
fn encode_digests_dyn(entries: &[DigestEntry<'_>], out: &mut dyn ByteSink) -> Result<usize, DigestError> {
    encode_digest_list_dyn(
        entries,
        |e| e.algorithm.len() + e.value.len() + 5,
        |e, s| {
            ensure!(sfv::is_valid_key(e.algorithm), DigestError::Sfv(SfvError::InvalidKey));
            ensure!(base64::is_valid_standard(e.value, true), DigestError::Sfv(SfvError::InvalidValue));
            Ok(crate::sink::write_slices::<128>(s, &[e.algorithm, b"=:", e.value, b":"])?)
        },
        out,
    )
}
crate::pub_getters! {
    #[inline] fn encode_digests[S: crate::ByteSink + ?Sized](entries: &[DigestEntry<'_>], out: &mut S) -> Result<usize, DigestError> => encode_digests_dyn(entries, &mut crate::sink::DynSinkRef(out)), "Transactionally encodes a non-empty slice of [`DigestEntry`] items as an RFC 9530 SFV dictionary into `out`.";
    #[inline] fn encode_want_digests[S: crate::ByteSink + ?Sized](prefs: &[DigestPreference<'_>], out: &mut S) -> Result<usize, DigestError> => encode_want_digests_dyn(prefs, &mut crate::sink::DynSinkRef(out)), "Transactionally encodes a non-empty slice of [`DigestPreference`] items (`0..=10`) as an RFC 9530 SFV dictionary into `out`.";
}
#[inline(never)]
fn encode_want_digests_dyn(prefs: &[DigestPreference<'_>], out: &mut dyn ByteSink) -> Result<usize, DigestError> {
    encode_digest_list_dyn(
        prefs,
        |p| p.algorithm.len() + 5,
        |p, s| {
            ensure!(p.weight <= 10, DigestError::InvalidPreference);
            ensure!(sfv::is_valid_key(p.algorithm), DigestError::Sfv(SfvError::InvalidKey));
            let w: &[u8] = if p.weight == 10 { b"=10" } else { &[b'=', b'0' + p.weight] };
            Ok(crate::sink::write_slices::<64>(s, &[p.algorithm, w])?)
        },
        out,
    )
}
