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

use crate::{_swar::HEX_LOWER, doc_err_enum, ensure, lower_hex_byte, read_le_u64, sink::write_atomic, swar_out8, trim_ows, ByteSink, CombinableTypedHeader, TypedHeader, TypedHeaderName};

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

crate::impl_from_sink_overflow!(TraceContextError => Overflow);

#[inline(always)]
const fn swar_bad_lhex8(w: u64) -> u64 {
    (w | (swar_out8(w, b'0', b'9') & swar_out8(w, b'a', b'f'))) & 0x8080_8080_8080_8080
}

#[inline(always)]
const fn decode_lhex8_unchecked(w: u64) -> [u8; 4] {
    let n = (w & 0x0f0f_0f0f_0f0f_0f0f) + (((w & 0x4040_4040_4040_4040) >> 6) * 9);
    let b = n.to_le_bytes();
    [(b[0] << 4) | b[1], (b[2] << 4) | b[3], (b[4] << 4) | b[5], (b[6] << 4) | b[7]]
}

#[inline(always)]
const fn write_hex_byte(dst: &mut [u8; 55], off: usize, v: u8) {
    dst[off] = HEX_LOWER[(v >> 4) as usize];
    dst[off + 1] = HEX_LOWER[(v & 0x0f) as usize];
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

        let version = lower_hex_byte(s[0], s[1]).ok_or(TraceContextError::InvalidHex)?;
        ensure!(version != 0xff, TraceContextError::UnsupportedVersion);
        if version == 0x00 {
            ensure!(s.len() == 55, TraceContextError::InvalidLength);
        } else if s.len() > 55 {
            ensure!(s[55] == b'-' && s.len() > 56 && s[s.len() - 1] != b'-', TraceContextError::InvalidLength);
            ensure!(s[56..].iter().all(|&b| b >= 0x20 && b != 0x7f), TraceContextError::InvalidValue);
        }

        // Branchless combined SWAR lowercase-hex validation across all 6 words, then unchecked nibble decoding.
        let (w0, w1, w2, w3, w4, w5) = (read_le_u64(s, 3), read_le_u64(s, 11), read_le_u64(s, 19), read_le_u64(s, 27), read_le_u64(s, 36), read_le_u64(s, 44));
        let bad = swar_bad_lhex8(w0) | swar_bad_lhex8(w1) | swar_bad_lhex8(w2) | swar_bad_lhex8(w3) | swar_bad_lhex8(w4) | swar_bad_lhex8(w5);
        ensure!(bad == 0, TraceContextError::InvalidHex);
        let trace_flags = lower_hex_byte(s[53], s[54]).ok_or(TraceContextError::InvalidHex)?;
        let (t0, t1, t2, t3) = (decode_lhex8_unchecked(w0), decode_lhex8_unchecked(w1), decode_lhex8_unchecked(w2), decode_lhex8_unchecked(w3));
        let (p0, p1) = (decode_lhex8_unchecked(w4), decode_lhex8_unchecked(w5));

        let trace_id = [t0[0], t0[1], t0[2], t0[3], t1[0], t1[1], t1[2], t1[3], t2[0], t2[1], t2[2], t2[3], t3[0], t3[1], t3[2], t3[3]];
        ensure!(u128::from_ne_bytes(trace_id) != 0, TraceContextError::ZeroTraceId);

        let parent_id = [p0[0], p0[1], p0[2], p0[3], p1[0], p1[1], p1[2], p1[3]];
        ensure!(u64::from_ne_bytes(parent_id) != 0, TraceContextError::ZeroParentId);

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

#[cold]
#[inline(never)]
fn classify_key_scan_err(input: &[u8], i: usize) -> TraceContextError {
    for &b in &input[i..] {
        if b == b',' {
            return TraceContextError::InvalidValue;
        }
        if b == b'=' {
            return TraceContextError::InvalidKey;
        }
    }
    TraceContextError::InvalidValue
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
            self.entries[saved_len as usize..self.len as usize].fill((b"", b""));
            self.len = saved_len;
        }
        res
    }

    fn append_header_inner(&mut self, input: &'a [u8]) -> Result<(), TraceContextError> {
        const SEEN_EMPTY: u8 = 0xFF;
        #[inline(always)]
        fn hash_key(k: &[u8], seed: u64) -> usize {
            (crate::hash_bytes_wy::<false>(k, seed) as usize) & 63
        }
        let mut seed = 0u64;
        let mut seen_tab: Option<[u8; 64]> = None;
        if self.len >= 4 {
            seed = crate::_swar::next_intmap_seed();
            let mut tab = [SEEN_EMPTY; 64];
            for (idx, &(k, _)) in self.as_slice().iter().enumerate() {
                let mut slot = hash_key(k, seed);
                while tab[slot] != SEEN_EMPTY {
                    slot = (slot + 1) & 63;
                }
                tab[slot] = idx as u8;
            }
            seen_tab = Some(tab);
        }
        let (len, mut i) = (input.len(), 0usize);
        while i < len {
            while i < len && matches!(input[i], b' ' | b'\t' | b',') {
                i += 1;
            }
            if i >= len {
                break;
            }
            let (key_start, mut at_pos) = (i, usize::MAX);
            while i < len {
                let b = input[i];
                if (crate::CHAR_FLAGS[b as usize] & crate::CF_TRACESTATE_KEY_TAIL) != 0 {
                    i += 1;
                    continue;
                }
                if b == b'=' {
                    break;
                }
                if b == b'@' && at_pos == usize::MAX {
                    at_pos = i;
                    i += 1;
                    continue;
                }
                return Err(classify_key_scan_err(input, i));
            }
            ensure!(i < len, TraceContextError::InvalidValue);
            let key = &input[key_start..i];
            if at_pos != usize::MAX {
                let (t_len, s_start) = (at_pos - key_start, at_pos + 1);
                let s_len = i - s_start;
                ensure!((1..=241).contains(&t_len) && (1..=14).contains(&s_len), TraceContextError::InvalidKey);
                let t0 = input[key_start];
                ensure!(t0.is_ascii_lowercase() || t0.is_ascii_digit(), TraceContextError::InvalidKey);
                ensure!(input[s_start].is_ascii_lowercase(), TraceContextError::InvalidKey);
            } else {
                let k_len = i - key_start;
                ensure!((1..=256).contains(&k_len), TraceContextError::InvalidKey);
                ensure!(input[key_start].is_ascii_lowercase(), TraceContextError::InvalidKey);
            }
            i += 1;
            let val_start = i;
            while i + 8 <= len {
                let w = read_le_u64(input, i);
                let m = crate::swar_bad_vchar8(w) | crate::_swar::word_has_mask(w, b',') | crate::_swar::word_has_mask(w, b'=');
                if m != 0 {
                    i += (m.trailing_zeros() >> 3) as usize;
                    break;
                }
                i += 8;
            }
            while i < len {
                let b = input[i];
                if b.wrapping_sub(0x20) > 0x5e || b == b',' || b == b'=' {
                    break;
                }
                i += 1;
            }
            let mut val_end = i;
            if i < len && input[i] == b'\t' {
                while i < len && matches!(input[i], b' ' | b'\t') {
                    i += 1;
                }
                ensure!(i == len || input[i] == b',', TraceContextError::InvalidValue);
            } else if i < len {
                ensure!(input[i] == b',', TraceContextError::InvalidValue);
            }
            while val_end > val_start && input[val_end - 1] == b' ' {
                val_end -= 1;
            }
            let val_len = val_end - val_start;
            ensure!((1..=256).contains(&val_len), TraceContextError::InvalidValue);
            let val = &input[val_start..val_end];
            let n = self.len as usize;
            if let Some(seen) = seen_tab.as_mut() {
                let mut slot = hash_key(key, seed);
                while seen[slot] != SEEN_EMPTY {
                    ensure!(self.entries[seen[slot] as usize].0 != key, TraceContextError::DuplicateKey);
                    slot = (slot + 1) & 63;
                }
                ensure!(n < MAX_TRACESTATE_MEMBERS, TraceContextError::TooManyMembers);
                seen[slot] = n as u8;
            } else {
                for &(existing_k, _) in &self.entries[..n] {
                    ensure!(existing_k != key, TraceContextError::DuplicateKey);
                }
                ensure!(n < MAX_TRACESTATE_MEMBERS, TraceContextError::TooManyMembers);
                if n + 1 >= 4 {
                    seed = crate::_swar::next_intmap_seed();
                    let mut tab = [SEEN_EMPTY; 64];
                    for (idx, &(k, _)) in self.entries[..n].iter().enumerate() {
                        let mut slot = hash_key(k, seed);
                        while tab[slot] != SEEN_EMPTY {
                            slot = (slot + 1) & 63;
                        }
                        tab[slot] = idx as u8;
                    }
                    let mut slot = hash_key(key, seed);
                    while tab[slot] != SEEN_EMPTY {
                        slot = (slot + 1) & 63;
                    }
                    tab[slot] = n as u8;
                    seen_tab = Some(tab);
                }
            }
            self.entries[n] = (key, val);
            self.len = (n + 1) as u8;
            if i < len {
                i += 1;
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

    #[cold]
    #[inline(never)]
    fn encode_dyn(&self, total: usize, out: &mut dyn ByteSink) -> Result<usize, TraceContextError> {
        if out.is_unbounded() {
            out.reserve(total);
        }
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

    /// Transactionally encodes this `tracestate` list into `out`.
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, TraceContextError> {
        let slice = self.as_slice();
        if slice.is_empty() {
            return Ok(0);
        }
        let mut total = slice.len() - 1;
        for &(k, v) in slice {
            total = total.checked_add(1).and_then(|n| n.checked_add(k.len())).and_then(|n| n.checked_add(v.len())).ok_or(TraceContextError::Overflow)?;
        }
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(total)
        {
            let mut pos = 0usize;
            for (idx, &(k, v)) in slice.iter().enumerate() {
                if idx > 0 {
                    dst[pos] = b',';
                    pos += 1;
                }
                dst[pos..pos + k.len()].copy_from_slice(k);
                pos += k.len();
                dst[pos] = b'=';
                pos += 1;
                dst[pos..pos + v.len()].copy_from_slice(v);
                pos += v.len();
            }
            return Ok(total);
        }
        self.encode_dyn(total, &mut crate::sink::DynSinkRef(out))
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
