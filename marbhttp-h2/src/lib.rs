//! Zero-dependency, `no_std`-capable HTTP/2 (RFC 9113) & HPACK (RFC 7541) codec
//! integrated with `marbhttp-header` and `marbhttp-header-secure`.
//!
//! # Quickstart: End-to-End HTTP/2 Request + `DATA` Verification
//! ```
//! use marbhttp_h2::{encode_frame, Frame, H2Config, H2Connection, H2Event, HpackEncoder, CLIENT_PREFACE};
//!
//! let (mut enc, mut block, mut wire) = (HpackEncoder::default(), Vec::new(), CLIENT_PREFACE.to_vec());
//! enc.encode_into(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")], &mut block);
//! encode_frame(&Frame::Headers { stream_id: 1, end_stream: false, end_headers: true, priority: None, header_block: &block, pad_len: 0 }, &mut wire).unwrap();
//! encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hello", pad_len: 0 }, &mut wire).unwrap();
//!
//! let mut conn = H2Connection::new(H2Config::new());
//! let pos = conn.feed_preface(&wire).unwrap();
//! let (H2Event::RequestHeaders { stream_id, head, end_stream }, n) = conn.feed_frame(&wire[pos..]).unwrap() else { unreachable!() };
//! assert_eq!((stream_id, end_stream, head.content_length, head.method(conn.header_scratch())), (1, false, Some(5), b"POST".as_slice()));
//! let (H2Event::Data { data, end_stream, .. }, _) = conn.feed_frame(&wire[pos + n..]).unwrap() else { unreachable!() };
//! assert_eq!((data, end_stream), (b"hello".as_slice(), true));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

macro_rules! ensure {
    ($cond:expr, $err:expr) => {
        if !($cond) {
            return Err($err);
        }
    };
}
macro_rules! doc_struct {
    ($(#[$m:meta])* pub struct $name:ident { $($f:ident: $t:ty => $d:literal;)* }) => {
        $(#[$m])* pub struct $name { $(#[doc = $d] pub $f: $t,)* }
    };
}
macro_rules! doc_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($v:ident $(($($t:ty),*))? => $d:literal;)* }) => {
        $(#[$m])* pub enum $name { $(#[doc = $d] $v $(($($t),*))?,)* }
    };
}
macro_rules! doc_struct_enum {
    ($(#[$m:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($var:ident => $vdoc:literal { $($field:ident: $ty:ty => $fdoc:literal,)* })* }) => {
        $(#[$m])* pub enum $name $(<$lt>)? { $(#[doc = $vdoc] $var { $(#[doc = $fdoc] $field: $ty,)* },)* }
    };
}
macro_rules! impl_default {
    ($ty:ty => $expr:expr) => {
        impl Default for $ty {
            fn default() -> Self {
                $expr
            }
        }
    };
}
macro_rules! pub_getters {
    () => {};
    ($(#[$a:meta])* const $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub const fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
        pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
        pub_getters!($($rest)*);
    };
}

pub mod conn;
pub mod error;
pub mod frame;
pub mod h2c;
pub mod hpack;

/// RFC 7541 Appendix B static Huffman encoder and 12-bit 2-symbol bit-buffer decoder.
pub mod huffman {
    use alloc::vec::Vec;
    use marbhttp_header_secure::huffman as shared;
    pub use marbhttp_header_secure::huffman::{huffman_encode, huffman_encoded_len};

    use crate::error::H2Error;

    #[inline]
    pub(crate) fn huffman_encode_shorter(input: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        shared::huffman_encode_shorter(input, out)
    }

    /// Decodes RFC 7541 Appendix B Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`.
    #[inline]
    pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H2Error> {
        shared::huffman_decode(input, out, max_out_len).map_err(|e| match e {
            shared::HuffmanError::InvalidCode => H2Error::InvalidHuffman,
            shared::HuffmanError::OutputTooLarge => H2Error::HeaderListTooLarge,
        })
    }
}

/// RFC 9113 §8.2/§8.3 and RFC 8441 HTTP/2 header validation integrated with `marbhttp-header-secure`.
pub mod validate {
    pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};

    marbhttp_header_secure::define_binary_http_validate!(
        "HTTP/2",
        H2RequestHead,
        H2ResponseHead,
        crate::hpack::HeaderBlockScratch,
        crate::error::H2Error,
        true,
        true,
        validate_h2_request,
        validate_h2_response,
        validate_h2_trailers,
        crate::hpack::HeaderBlockScratch::static_masks
    );
}

pub use conn::{H2Config, H2Connection, H2Event, H2Role, StreamState};
pub use error::{ErrorCode, H2Error};
pub use frame::{
    encode_frame, encode_settings, parse_frame, verify_preface, write_client_preface, Frame, FrameFlags, FrameHeader, FrameType, PrioritySpec, Setting, SettingId, SettingsIter, CLIENT_PREFACE,
    DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE,
};
pub use h2c::{decode_base64url_no_pad, decode_http2_settings, detect_cleartext_protocol, CleartextProtocol, H2C_UPGRADE_RESPONSE};
pub use hpack::{decode_int, encode_int, DynamicTable, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD, STATIC_TABLE};
pub use huffman::{huffman_decode, huffman_encode, huffman_encoded_len};
pub use validate::{validate_h2_request, validate_h2_response, validate_h2_trailers, Framing, H2RequestHead, H2ResponseHead, RequestMethod};

/// Alias for [`ErrorCode`] matching `marbhttp-h3::H3ErrorCode`.
pub type H2ErrorCode = ErrorCode;
/// Alias for [`Frame`] matching `marbhttp-h3::H3Frame`.
pub type H2Frame<'a> = Frame<'a>;
/// Alias for [`FrameType`] matching `marbhttp-h3::H3FrameType`.
pub type H2FrameType = FrameType;
/// Alias for [`Setting`] matching `marbhttp-h3::H3Setting`.
pub type H2Setting = Setting;
/// Alias for [`SettingId`] matching `marbhttp-h3::H3SettingId`.
pub type H2SettingId = SettingId;
