//! Standalone, zero-dependency, `no_std`-capable HTTP/1.x head security validator.
//!
//! ```
//! use marbhttp_header_secure::{Header, SecureConfig, Span, validate_request_headers_strict, validate_response_headers};
//! let sp = |off, len| Span { off, len };
//! let raw = b"GET /ws HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
//! let hs = [Header { name: sp(18, 4), value: sp(24, 6) }, Header { name: sp(32, 10), value: sp(44, 19) }, Header { name: sp(65, 7), value: sp(74, 9) }];
//! let cfg = SecureConfig::new().with_max_headers(32).with_max_content_length(1 << 20);
//! let m = validate_request_headers_strict(raw, &hs, &cfg, Some(sp(4, 3)), 1, Some(sp(0, 3))).unwrap();
//! assert!(m.should_keep_alive_request(1) && m.is_protocol_upgrade());
//! let r = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
//! let rm = validate_response_headers(r, &[Header { name: sp(17, 14), value: sp(33, 1) }], &cfg, 1, Some(200)).unwrap();
//! assert_eq!((rm.content_length, rm.should_keep_alive_response(1, Some(200))), (Some(4), true));
//! let r304 = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n";
//! let m304 = validate_response_headers(r304, &[Header { name: sp(27, 14), value: sp(43, 2) }], &cfg, 1, Some(304)).unwrap();
//! assert_eq!((m304.content_length, m304.should_keep_alive_response(1, Some(304))), (Some(42), true));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

mod macros;

#[doc(hidden)]
pub mod binary_http;
mod codec;
mod headers;
mod host;
mod http1;
#[doc(hidden)]
pub mod huffman;
mod known_header;
mod priority;
mod sink;
pub mod uri;
mod validate;

pub use binary_http::RequestMethod;
pub use codec::prefixed_int;
pub use headers::{
    _swar, normalized_eq_security, parse_content_length, stripped_eq_security, te_chunked, trim_ows, validate_method, value_control_free, ConnectionSignals, HeadMeta, Header, ParseError, ResponseFraming, SecureConfig,
    SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus, Span, HEX_LUT, TE_TOKEN_CHARS, TOKEN_MAP,
};
pub use host::host_valid;
pub use http1::{canonical_reason, encode_http1_request_head, encode_http1_response_head, Http1EncodeError};
pub use known_header::{classify_known_header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader};
pub use priority::ExtensiblePriority;
pub use sink::{ByteSink, SinkOverflow, SliceSink};
pub use validate::{validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, validate_response_headers, FramingState};
