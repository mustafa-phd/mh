//! RFC 9113 HTTP/2 error codes and unified `H2Error` type.

use core::fmt;
use marbhttp_header_secure::SecureError;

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
    ($($variant:ident => $code:ident, $msg:literal, $doc:literal;)*) => {
        /// Errors produced by HTTP/2 framing, HPACK, validation, and connection state machines.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum H2Error { $(#[doc = $doc] $variant,)* /// Error returned by `marbhttp-header-secure`.
            HeaderSecurity(SecureError), }
        impl H2Error {
            /// Maps this error to its corresponding RFC 9113 §7 [`ErrorCode`].
            #[inline] pub const fn error_code(&self) -> ErrorCode { match *self { $(Self::$variant => ErrorCode::$code,)* Self::HeaderSecurity(_) => ErrorCode::ProtocolError } }
        }
        impl fmt::Display for H2Error {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match *self { $(Self::$variant => f.write_str($msg),)* Self::HeaderSecurity(e) => write!(f, "HTTP/2 header security error: {e}") }
            }
        }
        impl From<SecureError> for H2Error { #[inline] fn from(err: SecureError) -> Self { Self::HeaderSecurity(err) } }
        impl core::error::Error for H2Error {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { match self { Self::HeaderSecurity(e) => Some(e), _ => None } }
        }
    };
}

define_h2_errors! {
    Incomplete => ProtocolError, "incomplete HTTP/2 input", "Input buffer does not yet contain a complete preface or frame.";
    InvalidPreface => ProtocolError, "invalid HTTP/2 client connection preface", "Client connection preface does not match RFC 9113 §3.4.";
    FrameSizeError => FrameSizeError, "HTTP/2 frame size error", "Frame payload length violates `max_frame_size` or fixed frame size rules.";
    ProtocolError => ProtocolError, "HTTP/2 protocol error", "General RFC 9113 protocol violation.";
    InvalidPadding => ProtocolError, "HTTP/2 invalid frame padding", "Padding length equals or exceeds remaining frame payload length.";
    InvalidStreamId => ProtocolError, "HTTP/2 invalid stream identifier", "Stream identifier is invalid for the frame type or violates monotonicity.";
    StreamClosed => StreamClosed, "HTTP/2 stream is closed", "Frame received for a closed or half-closed remote stream.";
    RefusedStream => RefusedStream, "HTTP/2 stream refused", "Stream refused because concurrency limit was reached.";
    FlowControlError => FlowControlError, "HTTP/2 flow-control error", "Flow-control window exhausted or violated.";
    WindowOverflow => FlowControlError, "HTTP/2 flow-control window overflow", "Flow-control window increment would overflow `2^31 - 1` or was zero.";
    ContinuationRequired => ProtocolError, "HTTP/2 CONTINUATION frame required", "Expected a `CONTINUATION` frame for the active header block.";
    UnexpectedContinuation => ProtocolError, "HTTP/2 unexpected CONTINUATION frame", "Received an unexpected `CONTINUATION` frame without an open header block.";
    ContinuationLimitExceeded => EnhanceYourCalm, "HTTP/2 CONTINUATION frame limit exceeded", "Exceeded configured `max_continuation_frames` flood limit.";
    RapidResetLimitExceeded => EnhanceYourCalm, "HTTP/2 RST_STREAM rate limit exceeded", "Exceeded configured `max_rst_stream_per_conn` Rapid Reset limit (CVE-2023-44487).";
    ControlFrameLimitExceeded => EnhanceYourCalm, "HTTP/2 control frame flood limit exceeded", "Exceeded configured `max_control_frames` flood limit.";
    MaxConcurrentStreamsExceeded => RefusedStream, "HTTP/2 maximum concurrent streams exceeded", "Exceeded configured `max_concurrent_streams` limit.";
    HeaderListTooLarge => ProtocolError, "HTTP/2 header list exceeds configured limit", "Decoded header list size exceeded configured `max_header_list_size`.";
    CompressionError => CompressionError, "HPACK compression error", "HPACK decoding or compression state error.";
    InvalidHuffman => CompressionError, "HPACK invalid Huffman encoding", "Invalid HPACK Huffman code or EOS padding.";
    IntegerOverflow => CompressionError, "HPACK integer overflow", "HPACK integer representation overflowed.";
    InvalidTableIndex => CompressionError, "HPACK invalid table index", "HPACK static/dynamic table index is zero or out of bounds.";
    InvalidDynamicTableSizeUpdate => CompressionError, "HPACK invalid dynamic table size update", "HPACK dynamic table size update appeared mid-block or exceeded protocol max.";
    InvalidPseudoHeader => ProtocolError, "HTTP/2 invalid pseudo-header", "Missing, duplicate, unknown, or misordered HTTP/2 pseudo-header.";
    ForbiddenHeader => ProtocolError, "HTTP/2 forbidden connection-specific header", "Forbidden HTTP/1.x connection-specific header or invalid `te` header.";
    InvalidHeaderName => ProtocolError, "HTTP/2 invalid header name", "Invalid HTTP/2 header name (uppercase, empty, or non-tchar).";
    InvalidHeaderValue => ProtocolError, "HTTP/2 invalid header value", "Invalid HTTP/2 header value (control characters or leading/trailing whitespace).";
    ContentLengthMismatch => ProtocolError, "HTTP/2 DATA length does not match content-length", "Received `DATA` length does not match `content-length` on `END_STREAM` or overflowed it.";
    BodyTooLarge => ProtocolError, "HTTP/2 request body exceeds configured maximum size", "Request body or `content-length` exceeded configured maximum size.";
    BufferTooSmall => InternalError, "destination buffer too small", "Destination buffer is too small for encoding.";
    H2cUpgradeDisabled => ProtocolError, "h2c HTTP/1.1 upgrade is disabled", "`h2c` HTTP/1.1 upgrade is disabled by [`crate::H2Config::allow_h2c_upgrade`].";
    InvalidH2cUpgrade => ProtocolError, "invalid h2c HTTP/1.1 upgrade request", "Invalid HTTP/1.1 `Upgrade: h2c` request or `HTTP2-Settings` header.";
}
