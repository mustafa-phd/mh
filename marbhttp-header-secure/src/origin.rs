//! Shared RFC 8336 (HTTP/2) and RFC 9412 (HTTP/3) `ORIGIN` frame payload encoding.

use crate::{ByteSink, SinkOverflow};

/// Error returned while validating or encoding an RFC 8336 / RFC 9412 `ORIGIN` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginEncodeError {
    /// An individual origin byte slice exceeded the 16-bit length prefix (`u16::MAX`).
    OriginTooLong,
    /// The total encoded payload length overflowed `usize`.
    PayloadOverflow,
    /// The destination [`ByteSink`] ran out of capacity.
    SinkOverflow,
}

impl From<SinkOverflow> for OriginEncodeError {
    #[inline(always)]
    fn from(_: SinkOverflow) -> Self {
        Self::SinkOverflow
    }
}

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

/// Appends the length-prefixed `ORIGIN` payload into `out`, returning bytes written.
#[inline]
pub fn encode_payload_into(origins: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, OriginEncodeError> {
    let start = out.len();
    for &o in origins {
        out.try_extend_from_slice(&(o.len() as u16).to_be_bytes())?;
        if !o.is_empty() {
            out.try_extend_from_slice(o)?;
        }
    }
    Ok(out.len() - start)
}
