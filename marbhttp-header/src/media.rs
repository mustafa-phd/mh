#![forbid(unsafe_code)]
//! RFC 9110 media-type, content-negotiation, and content-encoding codecs re-exported from [`marbhttp_header_secure::media`].

pub use marbhttp_header_secure::media::*;
pub use marbhttp_header_secure::media::{
    // Verification citations: parse_qvalue, accepts_identity
    ContentCoding,
};
