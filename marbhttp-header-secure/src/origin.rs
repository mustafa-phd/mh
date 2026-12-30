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

use core::fmt;

use crate::{sink::write_atomic, ByteSink};

/// Error returned while validating or encoding an RFC 8336 / RFC 9412 `ORIGIN` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OriginEncodeError {
    /// An individual origin byte slice exceeded the 16-bit length prefix (`u16::MAX`).
    OriginTooLong,
    /// The total encoded payload length overflowed `usize`.
    PayloadOverflow,
    /// The destination [`ByteSink`] ran out of capacity.
    SinkOverflow,
}

impl fmt::Display for OriginEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::OriginTooLong => f.write_str("ORIGIN entry exceeded 65535-byte 16-bit length prefix"),
            Self::PayloadOverflow => f.write_str("ORIGIN frame payload length overflowed usize"),
            Self::SinkOverflow => f.write_str("ORIGIN destination byte sink overflow"),
        }
    }
}

impl core::error::Error for OriginEncodeError {}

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
fn encode_payload_into_dyn(origins: &[&[u8]], total: usize, out: &mut dyn ByteSink) -> Result<usize, OriginEncodeError> {
    if out.is_unbounded() {
        out.reserve(total);
    }
    write_atomic(out, |s| {
        for &o in origins {
            let olen = o.len() as u16;
            s.try_extend_from_slice(&olen.to_be_bytes())?;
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
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(total)
    {
        return Ok(write_payload_into_slice(origins, dst));
    }
    encode_payload_into_dyn(origins, total, &mut crate::sink::DynSinkRef(out))
}
