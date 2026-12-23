//! Zero-dependency, `no_std`-capable HTTP/2 (RFC 9113) & HPACK (RFC 7541) codec
//! integrated with `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`,
//! and `marbhttp-body-secure`.
//!
//! # Quickstart: End-to-End HTTP/2 Request + `DATA` Verification
//! ```
//! use marbhttp_h2::{
//!     encode_frame, Frame, H2Config, H2Connection, H2Event, HpackEncoder, CLIENT_PREFACE,
//! };
//!
//! let mut enc = HpackEncoder::default();
//! let mut block = Vec::new();
//! enc.encode_into(
//!     &[
//!         (b":method", b"POST"),
//!         (b":scheme", b"https"),
//!         (b":authority", b"api.example.com"),
//!         (b":path", b"/v1/items"),
//!         (b"content-length", b"5"),
//!     ],
//!     &mut block,
//! );
//!
//! let mut wire = Vec::new();
//! wire.extend_from_slice(CLIENT_PREFACE);
//! encode_frame(
//!     &Frame::Headers {
//!         stream_id: 1,
//!         end_stream: false,
//!         end_headers: true,
//!         priority: None,
//!         header_block: &block,
//!         pad_len: 0,
//!     },
//!     &mut wire,
//! )
//! .unwrap();
//! encode_frame(
//!     &Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 0 },
//!     &mut wire,
//! )
//! .unwrap();
//!
//! let mut conn = H2Connection::new(H2Config::new());
//! let mut pos = conn.feed_preface(&wire).unwrap();
//! let (H2Event::RequestHeaders { stream_id, head, end_stream }, n) =
//!     conn.feed_frame(&wire[pos..]).unwrap()
//! else {
//!     unreachable!();
//! };
//! pos += n;
//! assert_eq!((stream_id, end_stream, head.content_length), (1, false, Some(5)));
//! assert_eq!(head.method(conn.header_scratch()), b"POST");
//!
//! let (H2Event::Data { data, end_stream, .. }, _) = conn.feed_frame(&wire[pos..]).unwrap() else {
//!     unreachable!();
//! };
//! assert_eq!((data, end_stream), (b"hello".as_slice(), true));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

pub mod conn;
pub mod error;
pub mod frame;
pub mod h2c;
pub mod hpack;
pub mod huffman;
pub mod validate;

#[cfg(test)]
mod tests;

pub use conn::{H2Config, H2Connection, H2Event, StreamState};
pub use error::{ErrorCode, H2Error};
pub use frame::{
    encode_frame, encode_settings, parse_frame, verify_preface, Frame, FrameFlags, FrameHeader, FrameType, PrioritySpec, Setting, SettingId, SettingsIter, CLIENT_PREFACE, DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN,
    MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE,
};
pub use h2c::{decode_base64url_no_pad, decode_http2_settings, detect_cleartext_protocol, is_client_preface_prefix, parse_h2c_upgrade, write_h2c_upgrade_response, CleartextProtocol, H2cUpgrade, H2C_UPGRADE_RESPONSE};
pub use hpack::{decode_int, encode_int, DynamicTable, HeaderBlockScratch, HpackDecoder, HpackEncoder, DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD, STATIC_TABLE};
pub use huffman::{huffman_decode, huffman_encode, huffman_encoded_len};
pub use validate::{validate_h2_request, validate_h2_response, validate_h2_trailers, H2RequestHead, H2ResponseHead};
