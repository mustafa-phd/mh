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

/// RFC 9113 HTTP/2 error codes, error scoping, and unified `H2Error` type.
pub mod error {
    use core::fmt;
    use marbhttp_header_secure::{SecureError, SinkOverflow};

    doc_enum! {
        /// RFC 9113 §5.4 error scope indicating whether an [`H2Error`] terminates a single stream, the whole connection, or is a local operational error.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ErrorScope {
            Connection => "Connection-level error (RFC 9113 §5.4.1): send `GOAWAY` and close the connection.";
            Stream => "Stream-level error (RFC 9113 §5.4.2): send `RST_STREAM` for the affected stream; the connection remains healthy.";
            Local => "Local or transient operational error (e.g. `Incomplete` input or caller `BufferTooSmall`).";
        }
    }

    doc_struct! {
        /// Context preserved when a stream-level error occurs in [`crate::H2Connection`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct StreamErrorContext {
            stream_id: u32 => "Affected HTTP/2 stream identifier.";
            error_code: ErrorCode => "RFC 9113 §7 wire error code to emit in `RST_STREAM`.";
            error: H2Error => "Underlying [`H2Error`] that triggered the stream error.";
        }
    }

    macro_rules! define_error_codes {
        ($($variant:ident = $code:literal => $name:literal, $doc:literal;)*) => {
            /// HTTP/2 error codes defined in RFC 9113 §7.
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
            pub enum ErrorCode { $(#[doc = $doc] $variant,)* /// Unrecognized 32-bit extension error code.
                Unknown(u32), }
            impl ErrorCode {
                /// Converts a raw 32-bit wire error code into an [`ErrorCode`].
                #[inline] pub const fn from_u32(code: u32) -> Self { match code { $($code => Self::$variant,)* other => Self::Unknown(other) } }
                /// Returns the raw 32-bit wire representation of this error code.
                #[inline] pub const fn as_u32(self) -> u32 { match self { $(Self::$variant => $code,)* Self::Unknown(code) => code } }
            }
            impl fmt::Display for ErrorCode {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    match *self { $(Self::$variant => f.write_str($name),)* Self::Unknown(code) => write!(f, "UNKNOWN({code:#x})") }
                }
            }
        };
    }

    define_error_codes! {
        NoError = 0x0 => "NO_ERROR", "`0x0`: Graceful shutdown.";
        ProtocolError = 0x1 => "PROTOCOL_ERROR", "`0x1`: Protocol error detected.";
        InternalError = 0x2 => "INTERNAL_ERROR", "`0x2`: Implementation fault.";
        FlowControlError = 0x3 => "FLOW_CONTROL_ERROR", "`0x3`: Flow-control limits exceeded.";
        SettingsTimeout = 0x4 => "SETTINGS_TIMEOUT", "`0x4`: Settings not acknowledged.";
        StreamClosed = 0x5 => "STREAM_CLOSED", "`0x5`: Frame received for closed stream.";
        FrameSizeError = 0x6 => "FRAME_SIZE_ERROR", "`0x6`: Frame size incorrect.";
        RefusedStream = 0x7 => "REFUSED_STREAM", "`0x7`: Stream not processed.";
        Cancel = 0x8 => "CANCEL", "`0x8`: Stream cancelled.";
        CompressionError = 0x9 => "COMPRESSION_ERROR", "`0x9`: Compression state not updated.";
        ConnectError = 0xa => "CONNECT_ERROR", "`0xa`: TCP connection error for CONNECT method.";
        EnhanceYourCalm = 0xb => "ENHANCE_YOUR_CALM", "`0xb`: Processing capacity exceeded.";
        InadequateSecurity = 0xc => "INADEQUATE_SECURITY", "`0xc`: Negotiated TLS parameters not acceptable.";
        Http11Required = 0xd => "HTTP_1_1_REQUIRED", "`0xd`: Use HTTP/1.1 for the request.";
    }

    macro_rules! define_h2_errors {
        ($($variant:ident => $code:ident, $scope:ident, $msg:literal, $doc:literal;)*) => {
            /// Errors produced by HTTP/2 framing, HPACK, validation, and connection state machines.
            #[non_exhaustive]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub enum H2Error { $(#[doc = $doc] $variant,)* /// Error returned by `marbhttp-header-secure`.
                HeaderSecurity(SecureError), }
            impl H2Error {
                /// Maps this error to its corresponding RFC 9113 §7 [`ErrorCode`].
                #[inline] pub const fn error_code(&self) -> ErrorCode { match *self { $(Self::$variant => ErrorCode::$code,)* Self::HeaderSecurity(_) => ErrorCode::ProtocolError } }
                /// Returns whether this error is stream-scoped, connection-scoped, or local.
                #[inline] pub const fn scope(&self) -> ErrorScope { match *self { $(Self::$variant => ErrorScope::$scope,)* Self::HeaderSecurity(_) => ErrorScope::Stream } }
                /// Returns `true` if this error requires closing the entire HTTP/2 connection (`GOAWAY`).
                #[inline] pub const fn is_connection_error(&self) -> bool { matches!(self.scope(), ErrorScope::Connection) }
                /// Returns `true` if this error is stream-scoped (`RST_STREAM`) rather than connection-scoped (`GOAWAY`).
                #[inline] pub const fn is_stream_error(&self) -> bool { matches!(self.scope(), ErrorScope::Stream) }
                /// Returns `true` if this error is a local/transient operational error (e.g. `Incomplete` or `BufferTooSmall`).
                #[inline] pub const fn is_local_error(&self) -> bool { matches!(self.scope(), ErrorScope::Local) }
            }
            impl fmt::Display for H2Error {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    match *self { $(Self::$variant => f.write_str($msg),)* Self::HeaderSecurity(e) => write!(f, "HTTP/2 header security error: {e}") }
                }
            }
            impl From<SecureError> for H2Error { #[inline] fn from(err: SecureError) -> Self { Self::HeaderSecurity(err) } }
            impl From<SinkOverflow> for H2Error { #[inline] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
            impl core::error::Error for H2Error {
                fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { match self { Self::HeaderSecurity(e) => Some(e), _ => None } }
            }
        };
    }

    define_h2_errors! {
        Incomplete => ProtocolError, Local, "incomplete HTTP/2 input", "Input buffer does not yet contain a complete preface or frame.";
        InvalidPreface => ProtocolError, Connection, "invalid HTTP/2 client connection preface", "Client connection preface does not match RFC 9113 §3.4.";
        FrameSizeError => FrameSizeError, Connection, "HTTP/2 frame size error", "Frame payload length violates `max_frame_size` or fixed frame size rules.";
        ProtocolError => ProtocolError, Connection, "HTTP/2 protocol error", "General RFC 9113 protocol violation.";
        StreamProtocolError => ProtocolError, Stream, "HTTP/2 stream protocol error", "Stream-scoped RFC 9113 protocol violation (e.g. zero-increment stream `WINDOW_UPDATE`).";
        InvalidPadding => ProtocolError, Connection, "HTTP/2 invalid frame padding", "Padding length equals or exceeds remaining frame payload length.";
        InvalidStreamId => ProtocolError, Connection, "HTTP/2 invalid stream identifier", "Stream identifier is invalid for the frame type or violates monotonicity.";
        StreamClosed => StreamClosed, Stream, "HTTP/2 stream is closed", "Frame received for a closed or half-closed remote stream.";
        RefusedStream => RefusedStream, Stream, "HTTP/2 stream refused", "Stream refused because concurrency limit or GOAWAY was reached.";
        FlowControlError => FlowControlError, Connection, "HTTP/2 flow-control error", "Connection flow-control window exhausted or violated.";
        StreamFlowControlError => FlowControlError, Stream, "HTTP/2 stream flow-control error", "Stream flow-control window exhausted or overflowed (RFC 9113 §6.9).";
        WindowOverflow => FlowControlError, Connection, "HTTP/2 flow-control window overflow", "Connection flow-control window increment would overflow `2^31 - 1` or was zero.";
        ContinuationRequired => ProtocolError, Connection, "HTTP/2 CONTINUATION frame required", "Expected a `CONTINUATION` frame for the active header block.";
        UnexpectedContinuation => ProtocolError, Connection, "HTTP/2 unexpected CONTINUATION frame", "Received an unexpected `CONTINUATION` frame without an open header block.";
        ContinuationLimitExceeded => EnhanceYourCalm, Connection, "HTTP/2 CONTINUATION frame limit exceeded", "Exceeded configured `max_continuation_frames` flood limit.";
        RapidResetLimitExceeded => EnhanceYourCalm, Connection, "HTTP/2 RST_STREAM rate limit exceeded", "Exceeded configured `max_rst_stream_per_conn` Rapid Reset limit (CVE-2023-44487).";
        ControlFrameLimitExceeded => EnhanceYourCalm, Connection, "HTTP/2 control frame flood limit exceeded", "Exceeded configured `max_control_frames` flood limit.";
        MaxConcurrentStreamsExceeded => RefusedStream, Stream, "HTTP/2 maximum concurrent streams exceeded", "Exceeded configured `max_concurrent_streams` limit.";
        HeaderListTooLarge => ProtocolError, Connection, "HTTP/2 header list exceeds configured limit", "Decoded header list size exceeded configured `max_header_list_size`.";
        CompressionError => CompressionError, Connection, "HPACK compression error", "HPACK decoding or compression state error.";
        InvalidHuffman => CompressionError, Connection, "HPACK invalid Huffman encoding", "Invalid HPACK Huffman code or EOS padding.";
        IntegerOverflow => CompressionError, Connection, "HPACK integer overflow", "HPACK integer representation overflowed.";
        InvalidTableIndex => CompressionError, Connection, "HPACK invalid table index", "HPACK static/dynamic table index is zero or out of bounds.";
        InvalidDynamicTableSizeUpdate => CompressionError, Connection, "HPACK invalid dynamic table size update", "HPACK dynamic table size update appeared mid-block or exceeded protocol max.";
        InvalidPseudoHeader => ProtocolError, Stream, "HTTP/2 invalid pseudo-header", "Missing, duplicate, unknown, or misordered HTTP/2 pseudo-header.";
        ForbiddenHeader => ProtocolError, Stream, "HTTP/2 forbidden connection-specific header", "Forbidden HTTP/1.x connection-specific header or invalid `te` header.";
        InvalidHeaderName => ProtocolError, Stream, "HTTP/2 invalid header name", "Invalid HTTP/2 header name (uppercase, empty, or non-tchar).";
        InvalidHeaderValue => ProtocolError, Stream, "HTTP/2 invalid header value", "Invalid HTTP/2 header value (control characters or leading/trailing whitespace).";
        ContentLengthMismatch => ProtocolError, Stream, "HTTP/2 DATA length does not match content-length", "Received `DATA` length does not match `content-length` on `END_STREAM` or overflowed it.";
        BodyTooLarge => ProtocolError, Stream, "HTTP/2 request body exceeds configured maximum size", "Request body or `content-length` exceeded configured maximum size.";
        BufferTooSmall => InternalError, Local, "destination buffer too small", "Destination buffer is too small for encoding.";
        H2cUpgradeDisabled => ProtocolError, Connection, "h2c HTTP/1.1 upgrade is disabled", "`h2c` HTTP/1.1 upgrade is disabled by [`crate::H2Config::allow_h2c_upgrade`].";
        InvalidH2cUpgrade => ProtocolError, Connection, "invalid h2c HTTP/1.1 upgrade request", "Invalid HTTP/1.1 `Upgrade: h2c` request or `HTTP2-Settings` header.";
    }
}

pub mod conn;
pub mod frame;
pub mod hpack;

pub use conn::h2c;

/// RFC 7541 Appendix B static Huffman encoder and 12-bit 2-symbol bit-buffer decoder.
pub mod huffman {
    use alloc::vec::Vec;
    use marbhttp_header_secure::huffman as shared;
    pub use marbhttp_header_secure::huffman::{huffman_encode, huffman_encode_into, huffman_encoded_len};

    use crate::error::H2Error;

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

    mod inner {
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

    pub(crate) use inner::map_err;
    pub use inner::{validate_h2_request, validate_h2_trailers, H2RequestHead, H2ResponseHead};

    /// Validates a decoded HTTP/2 response header block against RFC 9113 §8.3.2 (rejecting forbidden `:status: 101`).
    #[inline]
    pub fn validate_h2_response(scratch: &crate::hpack::HeaderBlockScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<H2ResponseHead, crate::error::H2Error> {
        let head = inner::validate_h2_response(scratch, cfg)?;
        ensure!(head.status != 101, crate::error::H2Error::InvalidPseudoHeader);
        Ok(head)
    }
}

pub use conn::{H2Config, H2Connection, H2Event, H2Role, PriorityScheduler, StreamState};
pub use error::{ErrorCode, ErrorScope, H2Error, StreamErrorContext};
pub use frame::{
    encode_frame, encode_settings, parse_frame, verify_preface, write_client_preface, Frame, FrameFlags, FrameHeader, FrameType, PrioritySpec, Setting, SettingId, SettingsIter, StreamPriority, CLIENT_PREFACE,
    DEFAULT_INITIAL_WINDOW_SIZE, FRAME_HEADER_LEN, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE,
};
pub use h2c::{decode_base64url_no_pad, decode_http2_settings, detect_cleartext_protocol, CleartextProtocol, H2C_UPGRADE_RESPONSE};
pub use hpack::{decode_int, encode_int, DynamicTable, HeaderBlockScratch, HpackDecoder, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD, STATIC_TABLE};
pub use huffman::{huffman_decode, huffman_encode, huffman_encode_into, huffman_encoded_len};
pub use marbhttp_header_secure::{ByteSink, SinkOverflow, SliceSink};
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
