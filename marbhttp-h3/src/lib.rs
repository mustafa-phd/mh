//! Zero-dependency, `no_std`-capable HTTP/3 (RFC 9114), QPACK (RFC 9204), and QUIC
//! packet & encryption-level lifecycle (RFC 9000 / RFC 9001) engine integrated with
//! `marbhttp-header` and `marbhttp-header-secure`.
//!
//! # Quickstart: End-to-End 1-RTT HTTP/3 Request + `DATA` Verification
//! ```
//! use marbhttp_h3::*;
//! let mut conn = H3Connection::new_established(H3Config::new());
//! let mut ctrl = Vec::new();
//! UniStreamType::Control.encode(&mut ctrl).unwrap();
//! encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], &mut ctrl).unwrap();
//! let (ty, n0) = conn.open_uni_stream(2, &ctrl).unwrap();
//! assert_eq!(ty, UniStreamType::Control);
//! assert!(matches!(conn.feed_control_frame(&ctrl[n0..]).unwrap().0, H3Event::Settings(_)));
//!
//! let (mut enc, mut fs, mut wire) = (QpackEncoder::new(0, true), Vec::new(), Vec::new());
//! enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")], &mut fs, None);
//! encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut wire).unwrap();
//! encode_h3_frame(&H3Frame::Data { payload: b"hello" }, &mut wire).unwrap();
//! let (H3Event::RequestHeaders { stream_id, head, fin, .. }, n1) = conn.feed_request_frame(0, &wire, true).unwrap() else { unreachable!() };
//! assert_eq!((stream_id, fin, head.content_length, head.method(conn.header_scratch())), (0, false, Some(5), b"POST".as_slice()));
//! let (H3Event::Data { data, fin, .. }, _) = conn.feed_request_frame(0, &wire[n1..], true).unwrap() else { unreachable!() };
//! assert_eq!((data, fin), (b"hello".as_slice(), true));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

macro_rules! bail_if {
    ($cond:expr, $err:expr) => {
        if $cond {
            return Err($err);
        }
    };
}
macro_rules! pub_consts { ($($doc:literal => $name:ident: $ty:ty = $val:expr;)*) => { $(#[doc = $doc] pub const $name: $ty = $val;)* }; }
macro_rules! pub_getters {
    ($($doc:literal => $vis:vis fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)*) => {
        $(#[doc = $doc] #[inline] $vis fn $name(&$this $(, $arg: $aty)*) -> $ret { $($body)* })*
    };
    ($($doc:literal => $vis:vis const fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)*) => {
        $(#[doc = $doc] #[inline] $vis const fn $name(&$this $(, $arg: $aty)*) -> $ret { $($body)* })*
    };
    ($($doc:literal => $vis:vis fn $name:ident(&mut $this:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? { $($body:tt)* };)*) => {
        $(#[doc = $doc] #[inline] $vis fn $name(&mut $this $(, $arg: $aty)*) $(-> $ret)? { $($body)* })*
    };
}
macro_rules! doc_struct {
    ($(#[$meta:meta])* pub struct $name:ident { $($fdoc:literal => $fvis:vis $f:ident: $ft:ty),* $(,)? }) => {
        $(#[$meta])* pub struct $name { $(#[doc = $fdoc] $fvis $f: $ft,)* }
    };
}
macro_rules! doc_enum {
    ($(#[$meta:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($vdoc:literal => $(#[$vmeta:meta])* $var:ident $({ $($fdoc:literal => $f:ident: $ft:ty),* $(,)? })? $(($($tt:ty),*))?;)* }) => {
        $(#[$meta])* pub enum $name $(<$lt>)? { $(#[doc = $vdoc] $(#[$vmeta])* $var $({ $(#[doc = $fdoc] $f: $ft,)* })? $(($($tt,)*))?,)* }
    };
}
macro_rules! impl_default { ($($ty:ty => $expr:expr;)*) => { $(impl Default for $ty { #[inline] fn default() -> Self { $expr } })* }; }

pub mod conn;
pub mod error;
pub mod frame;
pub mod qpack;
pub mod quic;
pub mod transport;
pub mod varint;

/// RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman encoder and 12-bit 2-symbol bit-buffer decoder.
pub mod huffman {
    use alloc::vec::Vec;
    use marbhttp_header_secure::huffman as shared;
    pub use marbhttp_header_secure::huffman::{huffman_encode, huffman_encoded_len};

    use crate::error::H3Error;

    #[inline(always)]
    fn map_err(e: shared::HuffmanError) -> H3Error {
        match e {
            shared::HuffmanError::InvalidCode => H3Error::InvalidHuffman,
            shared::HuffmanError::OutputTooLarge => H3Error::FieldSectionTooLarge,
        }
    }

    #[inline]
    pub(crate) fn huffman_encode_into_slice(input: &[u8], dst: &mut [u8]) -> Option<usize> {
        shared::huffman_encode_into_slice(input, dst)
    }

    #[inline]
    pub(crate) fn huffman_decode_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H3Error> {
        shared::huffman_decode_into_slice(input, dst).map_err(map_err)
    }

    /// Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`.
    #[inline]
    pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H3Error> {
        shared::huffman_decode(input, out, max_out_len).map_err(map_err)
    }
}

/// RFC 9114 §4.2/§4.3 & RFC 9220 HTTP/3 header validation integrated with `marbhttp-header-secure` and `marbhttp-header`.
pub mod validate {
    pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};
    marbhttp_header_secure::define_binary_http_validate!(
        "HTTP/3",
        H3RequestHead,
        H3ResponseHead,
        crate::qpack::QpackScratch,
        crate::error::H3Error,
        true,
        false,
        validate_h3_request,
        validate_h3_response,
        validate_h3_trailers,
        |sc: &crate::qpack::QpackScratch| sc.static_masks()
    );
}

pub use conn::{H3Config, H3Connection, H3Event, H3Role, PeerSettings};
pub use error::{H3Error, H3ErrorCode, QuicTransportErrorCode};
pub use frame::{decode_h3_datagram, encode_h3_datagram, encode_h3_frame, encode_h3_settings, parse_h3_frame, H3Frame, H3FrameHeader, H3FrameType, H3Setting, H3SettingId, H3SettingsIter, UniStreamType};
pub use huffman::{huffman_decode, huffman_encode, huffman_encoded_len};
pub use qpack::{
    decode_decoder_instruction, decode_encoder_instruction, decode_prefixed_int, encode_decoder_instruction, encode_encoder_instruction, encode_prefixed_int, static_entry, static_lookup, IndexingMode, QpackDecodeStatus,
    QpackDecoder, QpackDecoderInstruction, QpackDynamicTable, QpackEncoder, QpackEncoderInstruction, QpackScratch, DEFAULT_QPACK_TABLE_CAPACITY, QPACK_ENTRY_OVERHEAD, QPACK_STATIC_TABLE,
};
pub use quic::{
    detect_stateless_reset, encode_connection_close, encode_quic_packet_header, is_safe_zero_rtt_method, parse_connection_close, parse_quic_packet_header, ConnectionCloseFrame, EncryptionLevel, QuicLifecycle,
    QuicPacketHeader, VersionListIter, ZeroRttPolicy, ALPN_H3, ANTI_AMPLIFICATION_FACTOR, FRAME_CONNECTION_CLOSE_APP, FRAME_CONNECTION_CLOSE_TRANSPORT, MAX_CID_LEN, MIN_INITIAL_DATAGRAM_LEN, MIN_STATELESS_RESET_LEN,
    QUIC_VERSION_1, QUIC_VERSION_2, RETRY_INTEGRITY_TAG_LEN, STATELESS_RESET_TOKEN_LEN,
};
pub use transport::{H3TransportDriver, QuicTransport, TransportEvent};
pub use validate::{validate_h3_request, validate_h3_response, validate_h3_trailers, Framing, H3RequestHead, H3ResponseHead, RequestMethod};
pub use varint::{decode_varint, decode_varint_minimal, encode_varint, encode_varint_vec, varint_len, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B, MAX_VARINT_4B};
