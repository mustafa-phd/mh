//! Shared RFC 8336 (HTTP/2) and RFC 9412 (HTTP/3) `ORIGIN` frame payload encoding.
//!
//! ```
//! use marbhttp_header_secure::origin::{encode_payload_into, payload_len};
//! use marbhttp_header_secure::SliceSink;
//!
//! let origins: &[&[u8]] = &[b"https://example.com"];
//! assert_eq!(payload_len(origins), Ok(2 + 19));
//! let mut buf = [0u8; 32];
//! let mut sink = SliceSink::new(&mut buf);
//! let written = encode_payload_into(origins, &mut sink).unwrap();
//! assert_eq!(written, 21);
//! assert_eq!(&sink.as_slice()[..2], &19u16.to_be_bytes());
//! assert_eq!(&sink.as_slice()[2..], b"https://example.com");
//! ```

use crate::{doc_err_enum, impl_error_display, sink::write_atomic, ByteSink};

/// Error returned while iterating a 16-bit big-endian length-prefixed RFC 8336 / RFC 9412 `ORIGIN` frame payload.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OriginPayloadError {
    /// Payload ended mid-length prefix or before the declared origin bytes completed.
    Truncated,
}
impl_error_display!(OriginPayloadError { Truncated => "truncated ORIGIN frame payload" });

/// Zero-copy iterator over 16-bit big-endian length-prefixed origin entries in an RFC 8336 / RFC 9412 `ORIGIN` frame payload.
#[derive(Clone, Copy, Debug)]
pub struct OriginPayloadIter<'a> {
    rest: &'a [u8],
}
impl<'a> OriginPayloadIter<'a> {
    /// Creates a new [`OriginPayloadIter`] over `payload`.
    #[inline(always)]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { rest: payload }
    }
    /// Returns the remaining unparsed bytes of the payload.
    #[inline(always)]
    pub const fn remaining(&self) -> &'a [u8] {
        self.rest
    }
}
impl<'a> Iterator for OriginPayloadIter<'a> {
    type Item = Result<&'a [u8], OriginPayloadError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let Some((&hdr, tail)) = self.rest.split_first_chunk::<2>() else {
            self.rest = b"";
            return Some(Err(OriginPayloadError::Truncated));
        };
        let len = u16::from_be_bytes(hdr) as usize;
        let Some((origin, next)) = tail.split_at_checked(len) else {
            self.rest = b"";
            return Some(Err(OriginPayloadError::Truncated));
        };
        self.rest = next;
        Some(Ok(origin))
    }
}
impl core::iter::FusedIterator for OriginPayloadIter<'_> {}

doc_err_enum! {
    /// Error returned while validating or encoding an RFC 8336 / RFC 9412 `ORIGIN` payload.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum OriginEncodeError {
        OriginTooLong => "An individual origin byte slice exceeded the 16-bit length prefix (`u16::MAX`).", "ORIGIN entry exceeded 65535-byte 16-bit length prefix";
        PayloadOverflow => "The total encoded payload length overflowed `usize`.", "ORIGIN frame payload length overflowed usize";
        SinkOverflow => "The destination [`ByteSink`] ran out of capacity.", "ORIGIN destination byte sink overflow";
    }
}

crate::impl_from_sink_overflow!(OriginEncodeError => SinkOverflow);

/// Validates `origins` and returns the exact encoded `ORIGIN` frame payload length in bytes.
#[inline]
pub fn payload_len(origins: &[&[u8]]) -> Result<usize, OriginEncodeError> {
    let mut plen = 0usize;
    for &o in origins {
        let olen = usize::from(u16::try_from(o.len()).map_err(|_| OriginEncodeError::OriginTooLong)?);
        plen = plen.checked_add(2 + olen).ok_or(OriginEncodeError::PayloadOverflow)?;
    }
    Ok(plen)
}

/// Writes the length-prefixed `ORIGIN` payload directly into a pre-sized slice `dst`, returning bytes written.
#[inline]
pub fn write_payload_into_slice(origins: &[&[u8]], dst: &mut [u8]) -> usize {
    let mut off = 0usize;
    for &o in origins {
        dst[off..off + 2].copy_from_slice(&(o.len() as u16).to_be_bytes());
        off += 2;
        if !o.is_empty() {
            dst[off..off + o.len()].copy_from_slice(o);
            off += o.len();
        }
    }
    off
}

#[cold]
#[inline(never)]
fn encode_payload_into_fallback(origins: &[&[u8]], total: usize, out: &mut dyn ByteSink) -> Result<usize, OriginEncodeError> {
    if total <= 256 {
        let mut buf = [0u8; 256];
        write_payload_into_slice(origins, &mut buf[..total]);
        out.try_extend_from_slice(&buf[..total])?;
        return Ok(total);
    }
    if out.is_unbounded() {
        out.reserve(total);
    }
    write_atomic(out, |s| {
        for &o in origins {
            s.try_extend_from_slice(&(o.len() as u16).to_be_bytes())?;
            if !o.is_empty() {
                s.try_extend_from_slice(o)?;
            }
        }
        Ok(())
    })
}

/// Transactionally appends the length-prefixed `ORIGIN` payload into `out`, returning bytes written.
#[inline]
pub fn encode_payload_into<S: ByteSink + ?Sized>(origins: &[&[u8]], out: &mut S) -> Result<usize, OriginEncodeError> {
    let total = payload_len(origins)?;
    if total == 0 {
        return Ok(0);
    }
    if let Some(dst) = out.try_claim_slice(total) {
        write_payload_into_slice(origins, dst);
        return Ok(total);
    }
    encode_payload_into_fallback(origins, total, &mut crate::sink::DynSinkRef(out))
}
