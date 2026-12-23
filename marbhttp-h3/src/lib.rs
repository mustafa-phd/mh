//! Zero-dependency, `no_std`-capable HTTP/3 (RFC 9114), QPACK (RFC 9204), and QUIC
//! packet & encryption-level lifecycle (RFC 9000 / RFC 9001) engine integrated with
//! `marbhttp-header`, `marbhttp-header-secure`, `marbhttp-body`, and `marbhttp-body-secure`.
//!
//! # Quickstart: End-to-End 1-RTT HTTP/3 Request + `DATA` Verification
//! ```
//! use marbhttp_h3::{
//!     encode_h3_frame, encode_h3_settings, H3Config, H3Connection, H3Event, H3Frame, H3Setting,
//!     H3SettingId, QpackEncoder, UniStreamType,
//! };
//!
//! // 1. Establish server HTTP/3 connection (1-RTT confirmed) and open client Control stream.
//! let mut conn = H3Connection::new_established(H3Config::new());
//! let mut ctrl = Vec::new();
//! UniStreamType::Control.encode(&mut ctrl).unwrap();
//! encode_h3_settings(
//!     &[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }],
//!     &mut ctrl,
//! )
//! .unwrap();
//! let (ty, n0) = conn.open_uni_stream(2, &ctrl).unwrap();
//! assert_eq!(ty, UniStreamType::Control);
//! let (H3Event::Settings(_), _) = conn.feed_control_frame(&ctrl[n0..]).unwrap() else {
//!     unreachable!();
//! };
//!
//! // 2. Encode HTTP/3 request HEADERS (QPACK) + DATA frame on bidirectional stream 0.
//! let mut enc = QpackEncoder::new(0, true);
//! let mut field_section = Vec::new();
//! enc.encode_field_section(
//!     &[
//!         (b":method", b"POST"),
//!         (b":scheme", b"https"),
//!         (b":authority", b"api.example.com"),
//!         (b":path", b"/v1/items"),
//!         (b"content-length", b"5"),
//!     ],
//!     &mut field_section,
//!     None,
//! );
//! let mut stream_wire = Vec::new();
//! encode_h3_frame(&H3Frame::Headers { encoded_field_section: &field_section }, &mut stream_wire).unwrap();
//! encode_h3_frame(&H3Frame::Data { payload: b"hello" }, &mut stream_wire).unwrap();
//!
//! // 3. Feed frames into H3Connection (QPACK + marbhttp-header-secure + marbhttp-body-secure).
//! let (H3Event::RequestHeaders { stream_id, head, fin, .. }, n1) =
//!     conn.feed_request_frame(0, &stream_wire, true).unwrap()
//! else {
//!     unreachable!();
//! };
//! assert_eq!((stream_id, fin, head.content_length), (0, false, Some(5)));
//! assert_eq!(head.method(conn.header_scratch()), b"POST");
//!
//! let (H3Event::Data { data, fin, .. }, _) =
//!     conn.feed_request_frame(0, &stream_wire[n1..], true).unwrap()
//! else {
//!     unreachable!();
//! };
//! assert_eq!((data, fin), (b"hello".as_slice(), true));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

pub mod conn;
pub mod error;
pub mod frame;
pub mod huffman;
pub mod qpack;
pub mod quic;
pub mod transport;
pub mod validate;

#[cfg(test)]
mod tests;

pub use conn::{H3Config, H3Connection, H3Event, PeerSettings};
pub use error::{H3Error, H3ErrorCode, QuicTransportErrorCode};
pub use frame::{encode_h3_frame, encode_h3_settings, parse_h3_frame, H3Frame, H3FrameHeader, H3FrameType, H3Setting, H3SettingId, H3SettingsIter, UniStreamType};
pub use huffman::{huffman_decode, huffman_encode, huffman_encoded_len};
pub use qpack::{
    decode_decoder_instruction, decode_encoder_instruction, decode_prefixed_int, encode_decoder_instruction, encode_encoder_instruction, encode_prefixed_int, static_entry, static_lookup, QpackDecoder,
    QpackDecoderInstruction, QpackDynamicTable, QpackEncoder, QpackEncoderInstruction, QpackScratch, DEFAULT_QPACK_TABLE_CAPACITY, QPACK_ENTRY_OVERHEAD, QPACK_STATIC_TABLE,
};
pub use quic::{
    detect_stateless_reset, encode_connection_close, encode_quic_packet_header, is_safe_zero_rtt_method, parse_connection_close, parse_quic_packet_header, ConnectionCloseFrame, EncryptionLevel, QuicLifecycle,
    QuicPacketHeader, VersionListIter, ZeroRttPolicy, ALPN_H3, ANTI_AMPLIFICATION_FACTOR, FRAME_CONNECTION_CLOSE_APP, FRAME_CONNECTION_CLOSE_TRANSPORT, MAX_CID_LEN, MIN_INITIAL_DATAGRAM_LEN, MIN_STATELESS_RESET_LEN,
    QUIC_VERSION_1, QUIC_VERSION_2, RETRY_INTEGRITY_TAG_LEN, STATELESS_RESET_TOKEN_LEN,
};
pub use transport::{H3TransportDriver, QuicTransport, TransportEvent};
pub use validate::{validate_h3_request, validate_h3_response, validate_h3_trailers, H3RequestHead, H3ResponseHead};
pub use varint::{decode_varint, decode_varint_minimal, encode_varint, encode_varint_vec, varint_len, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B, MAX_VARINT_4B};

pub mod varint;
