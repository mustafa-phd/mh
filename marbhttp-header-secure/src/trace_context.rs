//! Zero-copy, `no_std`-compatible W3C Trace Context (`traceparent` and `tracestate`) parser and [`ByteSink`] encoder.
//!
//! Both [`Traceparent`] and [`Tracestate`] use [`TypedHeaderName::Custom`] so [`crate::KnownHeader::COUNT`] remains unchanged.
//!
//! ```
//! use marbhttp_header_secure::trace_context::{Traceparent, Tracestate};
//! use marbhttp_header_secure::SliceSink;
//!
//! let tp = Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
//! assert!(tp.is_sampled());
//! let mut buf = [0u8; 64];
//! let mut sink = SliceSink::new(&mut buf);
//! tp.encode(&mut sink).unwrap();
//! assert_eq!(sink.as_slice(), b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
//!
//! let ts = Tracestate::parse(b"rojo=00f067aa0ba902b7, congo=t61rcWkgMzE").unwrap();
//! assert_eq!(ts.get(b"rojo"), Some(b"00f067aa0ba902b7".as_slice()));
//! ```

use crate::{doc_err_enum, ensure, read_le_u64, sink::write_atomic, swar_out8, trim_ows, ByteSink, CombinableTypedHeader, SinkOverflow, TypedHeader, TypedHeaderName};

/// Maximum number of list members permitted in a W3C `tracestate` header (32).
pub const MAX_TRACESTATE_MEMBERS: usize = 32;

doc_err_enum! {
    /// Error returned when parsing or encoding W3C Trace Context (`traceparent` / `tracestate`) headers.
    #[non_exhaustive]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum TraceContextError {
        Empty => "Trace Context header value was empty.", "empty Trace Context header value";
        InvalidLength => "`traceparent` length violated W3C Trace Context format.", "invalid traceparent length";
        InvalidDelimiter => "`traceparent` was missing required `-` field delimiters.", "invalid traceparent delimiter";
        InvalidHex => "`traceparent` contained non-lowercase-hexadecimal characters.", "invalid lowercase hex in traceparent";
        UnsupportedVersion => "`traceparent` version `ff` is forbidden by W3C Trace Context.", "unsupported traceparent version ff";
        ZeroTraceId => "`traceparent` trace-id must not be all zeros.", "all-zero traceparent trace-id";
        ZeroParentId => "`traceparent` parent-id must not be all zeros.", "all-zero traceparent parent-id";
        InvalidKey => "`tracestate` list member key violated W3C Trace Context grammar.", "invalid tracestate key";
        InvalidValue => "`tracestate` list member value violated W3C Trace Context grammar.", "invalid tracestate value";
        DuplicateKey => "`tracestate` contained duplicate vendor keys.", "duplicate tracestate key";
        TooManyMembers => "`tracestate` exceeded the 32-member W3C Trace Context limit.", "too many tracestate members";
        Overflow => "Destination [`ByteSink`] overflowed.", "Trace Context sink overflow";
    }
}

impl From<SinkOverflow> for TraceContextError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::Overflow
    }
}

#[inline(always)]
const fn swar_bad_lhex8(w: u64) -> u64 {
    (w | (swar_out8(w, b'0', b'9') & swar_out8(w, b'a', b'f'))) & 0x8080_8080_8080_8080
}

#[inline(always)]
const fn lhex_nibble(b: u8) -> Option<u8> {
    if b >= b'0' && b <= b'9' {
        Some(b - b'0')
    } else if b >= b'a' && b <= b'f' {
        Some(b - b'a' + 10)
    } else {
        None
    }
}

#[inline(always)]
const fn lhex_byte(hi: u8, lo: u8) -> Option<u8> {
    match (lhex_nibble(hi), lhex_nibble(lo)) {
        (Some(h), Some(l)) => Some((h << 4) | l),
        _ => None,
    }
}

const LHEX: &[u8; 16] = b"0123456789abcdef";

#[inline(always)]
const fn write_hex_byte(dst: &mut [u8; 55], off: usize, v: u8) {
    dst[off] = LHEX[(v >> 4) as usize];
    dst[off + 1] = LHEX[(v & 0x0f) as usize];
}

/// Parsed W3C Trace Context `traceparent` header (`version-trace_id-parent_id-trace_flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Traceparent {
    /// 8-bit version (`0x00`..=`0xfe`; `0xff` is forbidden).
    pub version: u8,
    /// 16-byte globally unique trace identifier (non-zero).
    pub trace_id: [u8; 16],
    /// 8-byte parent span identifier (non-zero).
    pub parent_id: [u8; 8],
    /// 8-bit trace flags (bit 0 = sampled).
    pub trace_flags: u8,
}

impl Traceparent {
    /// Parses and validates a W3C `traceparent` header value in a single pass using SWAR lowercase-hex checks.
    pub fn parse(input: &[u8]) -> Result<Self, TraceContextError> {
        let s = trim_ows(input);
        ensure!(!s.is_empty(), TraceContextError::Empty);
        ensure!(s.len() >= 55, TraceContextError::InvalidLength);
        ensure!(s[2] == b'-' && s[35] == b'-' && s[52] == b'-', TraceContextError::InvalidDelimiter);

        let version = lhex_byte(s[0], s[1]).ok_or(TraceContextError::InvalidHex)?;
        ensure!(version != 0xff, TraceContextError::UnsupportedVersion);
        if version == 0x00 {
            ensure!(s.len() == 55, TraceContextError::InvalidLength);
        } else if s.len() > 55 {
            ensure!(s[55] == b'-', TraceContextError::InvalidLength);
        }

        // SWAR lowercase-hex validation over the 32-byte trace-id and 16-byte parent-id.
        let bad = swar_bad_lhex8(read_le_u64(s, 3))
            | swar_bad_lhex8(read_le_u64(s, 11))
            | swar_bad_lhex8(read_le_u64(s, 19))
            | swar_bad_lhex8(read_le_u64(s, 27))
            | swar_bad_lhex8(read_le_u64(s, 36))
            | swar_bad_lhex8(read_le_u64(s, 44));
        ensure!(bad == 0, TraceContextError::InvalidHex);

        let trace_flags = lhex_byte(s[53], s[54]).ok_or(TraceContextError::InvalidHex)?;

        let mut trace_id = [0u8; 16];
        let mut trace_or = 0u8;
        let mut i = 0usize;
        while i < 16 {
            let b = lhex_byte(s[3 + i * 2], s[4 + i * 2]).ok_or(TraceContextError::InvalidHex)?;
            trace_id[i] = b;
            trace_or |= b;
            i += 1;
        }
        ensure!(trace_or != 0, TraceContextError::ZeroTraceId);

        let mut parent_id = [0u8; 8];
        let mut parent_or = 0u8;
        let mut j = 0usize;
        while j < 8 {
            let b = lhex_byte(s[36 + j * 2], s[37 + j * 2]).ok_or(TraceContextError::InvalidHex)?;
            parent_id[j] = b;
            parent_or |= b;
            j += 1;
        }
        ensure!(parent_or != 0, TraceContextError::ZeroParentId);

        Ok(Self { version, trace_id, parent_id, trace_flags })
    }

    /// Returns `true` when the W3C `sampled` bit (`0x01`) is set in `trace_flags`.
    #[inline(always)]
    pub const fn is_sampled(&self) -> bool {
        (self.trace_flags & 0x01) != 0
    }

    /// Returns a copy of this `traceparent` with an updated `parent_id`.
    #[inline(always)]
    pub const fn with_parent_id(mut self, parent_id: [u8; 8]) -> Self {
        self.parent_id = parent_id;
        self
    }

    /// Returns a copy of this `traceparent` with the `sampled` flag bit set or cleared.
    #[inline(always)]
    pub const fn with_sampled(mut self, sampled: bool) -> Self {
        if sampled {
            self.trace_flags |= 0x01;
        } else {
            self.trace_flags &= !0x01;
        }
        self
    }

    /// Formats this `traceparent` into a caller-supplied 55-byte buffer without allocation.
    #[inline]
    pub const fn format_into<'b>(&self, buf: &'b mut [u8; 55]) -> &'b [u8] {
        write_hex_byte(buf, 0, self.version);
        buf[2] = b'-';
        let mut i = 0usize;
        while i < 16 {
            write_hex_byte(buf, 3 + i * 2, self.trace_id[i]);
            i += 1;
        }
        buf[35] = b'-';
        let mut j = 0usize;
        while j < 8 {
            write_hex_byte(buf, 36 + j * 2, self.parent_id[j]);
            j += 1;
        }
        buf[52] = b'-';
        write_hex_byte(buf, 53, self.trace_flags);
        buf.as_slice()
    }

    /// Validates invariants and transactionally encodes this `traceparent` into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, TraceContextError> {
        ensure!(self.version != 0xff, TraceContextError::UnsupportedVersion);
        ensure!(self.trace_id != [0u8; 16], TraceContextError::ZeroTraceId);
        ensure!(self.parent_id != [0u8; 8], TraceContextError::ZeroParentId);
        let mut buf = [0u8; 55];
        let formatted = self.format_into(&mut buf);
        write_atomic(out, |s| Ok(s.try_extend_from_slice(formatted)?))
    }
}

impl<'a> TypedHeader<'a> for Traceparent {
    type DecodeError = TraceContextError;
    type EncodeError = TraceContextError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"traceparent");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

#[inline(always)]
const fn is_tracestate_key_tail(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'*' | b'/')
}

#[inline]
fn validate_tracestate_key(key: &[u8]) -> Result<(), TraceContextError> {
    ensure!(!key.is_empty() && key.len() <= 256, TraceContextError::InvalidKey);
    if let Some(at) = key.iter().position(|&b| b == b'@') {
        let tenant = &key[..at];
        let system = &key[at + 1..];
        ensure!(!tenant.is_empty() && tenant.len() <= 241, TraceContextError::InvalidKey);
        ensure!(!system.is_empty() && system.len() <= 14, TraceContextError::InvalidKey);
        ensure!(tenant[0].is_ascii_lowercase() || tenant[0].is_ascii_digit(), TraceContextError::InvalidKey);
        ensure!(system[0].is_ascii_lowercase(), TraceContextError::InvalidKey);
        ensure!(tenant[1..].iter().all(|&b| is_tracestate_key_tail(b)), TraceContextError::InvalidKey);
        ensure!(system[1..].iter().all(|&b| is_tracestate_key_tail(b)), TraceContextError::InvalidKey);
        Ok(())
    } else {
        ensure!(key[0].is_ascii_lowercase(), TraceContextError::InvalidKey);
        ensure!(key[1..].iter().all(|&b| is_tracestate_key_tail(b)), TraceContextError::InvalidKey);
        Ok(())
    }
}

#[inline]
fn validate_tracestate_value(val: &[u8]) -> Result<(), TraceContextError> {
    ensure!(!val.is_empty() && val.len() <= 256, TraceContextError::InvalidValue);
    let last = val[val.len() - 1];
    ensure!((0x21..=0x7e).contains(&last) && last != b',' && last != b'=', TraceContextError::InvalidValue);
    for &b in &val[..val.len() - 1] {
        ensure!((0x20..=0x7e).contains(&b) && b != b',' && b != b'=', TraceContextError::InvalidValue);
    }
    Ok(())
}

/// Zero-copy, allocation-free W3C Trace Context `tracestate` list (at most 32 vendor members).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tracestate<'a> {
    entries: [(&'a [u8], &'a [u8]); MAX_TRACESTATE_MEMBERS],
    len: u8,
}

impl<'a> Tracestate<'a> {
    /// Creates an empty [`Tracestate`].
    #[inline(always)]
    pub const fn empty() -> Self {
        Self { entries: [(b"", b""); MAX_TRACESTATE_MEMBERS], len: 0 }
    }

    /// Parses and validates a W3C `tracestate` header value in a single pass.
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, TraceContextError> {
        let mut state = Self::empty();
        state.append_header(input)?;
        Ok(state)
    }

    /// Parses and appends members from an additional `tracestate` header value in header order, enforcing the 32-member cap and rejecting duplicates.
    pub fn append_header(&mut self, input: &'a [u8]) -> Result<(), TraceContextError> {
        let saved_len = self.len;
        let res = self.append_header_inner(input);
        if res.is_err() {
            self.len = saved_len;
        }
        res
    }

    fn append_header_inner(&mut self, input: &'a [u8]) -> Result<(), TraceContextError> {
        let mut rest = input;
        loop {
            let (seg, tail) = match rest.iter().position(|&b| b == b',') {
                Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
                None => (rest, None),
            };
            let trimmed = trim_ows(seg);
            if !trimmed.is_empty() {
                let eq = trimmed.iter().position(|&b| b == b'=').ok_or(TraceContextError::InvalidValue)?;
                let key = &trimmed[..eq];
                let val = &trimmed[eq + 1..];
                validate_tracestate_key(key)?;
                validate_tracestate_value(val)?;
                for &(existing_k, _) in self.as_slice() {
                    ensure!(existing_k != key, TraceContextError::DuplicateKey);
                }
                let n = self.len as usize;
                ensure!(n < MAX_TRACESTATE_MEMBERS, TraceContextError::TooManyMembers);
                self.entries[n] = (key, val);
                self.len = (n + 1) as u8;
            }
            match tail {
                Some(t) => rest = t,
                None => break,
            }
        }
        Ok(())
    }

    /// Returns the number of vendor list members.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` when this `tracestate` has no list members.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the validated `(key, value)` members as a slice.
    #[inline(always)]
    pub fn as_slice(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.entries[..self.len as usize]
    }

    /// Returns an iterator over `(key, value)` members in list order.
    #[inline(always)]
    pub fn iter(&self) -> core::slice::Iter<'_, (&'a [u8], &'a [u8])> {
        self.as_slice().iter()
    }

    /// Looks up the value for vendor `key`.
    #[inline]
    pub fn get(&self, key: &[u8]) -> Option<&'a [u8]> {
        self.as_slice().iter().find(|&&(k, _)| k == key).map(|&(_, v)| v)
    }

    /// Transactionally encodes this `tracestate` list into `out`.
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, TraceContextError> {
        write_atomic(out, |s| {
            for (idx, &(k, v)) in self.as_slice().iter().enumerate() {
                if idx > 0 {
                    s.try_push(b',')?;
                }
                s.try_extend_from_slice(k)?;
                s.try_push(b'=')?;
                s.try_extend_from_slice(v)?;
            }
            Ok(())
        })
    }
}

impl<'a> TypedHeader<'a> for Tracestate<'a> {
    type DecodeError = TraceContextError;
    type EncodeError = TraceContextError;
    const NAME: TypedHeaderName = TypedHeaderName::Custom(b"tracestate");

    #[inline]
    fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
        Self::parse(value)
    }

    #[inline]
    fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
        Self::encode(self, out)
    }
}

impl<'a> CombinableTypedHeader<'a> for Tracestate<'a> {
    #[inline]
    fn combine_value(&mut self, value: &'a [u8]) -> Result<(), Self::DecodeError> {
        self.append_header(value)
    }
}
