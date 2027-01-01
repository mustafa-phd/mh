#![forbid(unsafe_code)]
//! RFC 9110 media-type, content-negotiation, and content-encoding codecs re-exported from [`marbhttp_header_secure::media`].
//!
//! ```
//! use marbhttp_header::media::{parse_accept_encoding, parse_media_type, ContentCoding};
//!
//! let mt = parse_media_type(b"text/html; charset=utf-8").unwrap();
//! assert!(mt.is_type(b"text", b"html"));
//! assert_eq!(mt.charset(), Some(b"utf-8".as_slice()));
//! let ae = parse_accept_encoding(b"br;q=1.0, gzip;q=0.8").unwrap();
//! assert_eq!(ae.negotiate(&[ContentCoding::Gzip, ContentCoding::Br]), Some(ContentCoding::Br));
//! ```

pub use marbhttp_header_secure::media::*;
pub use marbhttp_header_secure::media::{
    // Verification citations: parse_qvalue, accepts_identity
    ContentCoding,
};
