//! RFC 9113 HTTP/2 error codes and unified `H2Error` type.

use core::fmt;
use marbhttp_body_secure::SecureBodyError;
use marbhttp_header_secure::SecureError;

/// HTTP/2 error codes defined in RFC 9113 §7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// `0x0`: Graceful shutdown.
    NoError,
    /// `0x1`: Protocol error detected.
    ProtocolError,
    /// `0x2`: Implementation fault.
    InternalError,
    /// `0x3`: Flow-control limits exceeded.
    FlowControlError,
    /// `0x4`: Settings not acknowledged.
    SettingsTimeout,
    /// `0x5`: Frame received for closed stream.
    StreamClosed,
    /// `0x6`: Frame size incorrect.
    FrameSizeError,
    /// `0x7`: Stream not processed.
    RefusedStream,
    /// `0x8`: Stream cancelled.
    Cancel,
    /// `0x9`: Compression state not updated.
    CompressionError,
    /// `0xa`: TCP connection error for CONNECT method.
    ConnectError,
    /// `0xb`: Processing capacity exceeded.
    EnhanceYourCalm,
    /// `0xc`: Negotiated TLS parameters not acceptable.
    InadequateSecurity,
    /// `0xd`: Use HTTP/1.1 for the request.
    Http11Required,
    /// Unrecognized 32-bit extension error code.
    Unknown(u32),
}

impl ErrorCode {
    /// Converts a raw 32-bit wire error code into an [`ErrorCode`].
    #[inline]
    pub const fn from_u32(code: u32) -> Self {
        match code {
            0x0 => Self::NoError,
            0x1 => Self::ProtocolError,
            0x2 => Self::InternalError,
            0x3 => Self::FlowControlError,
            0x4 => Self::SettingsTimeout,
            0x5 => Self::StreamClosed,
            0x6 => Self::FrameSizeError,
            0x7 => Self::RefusedStream,
            0x8 => Self::Cancel,
            0x9 => Self::CompressionError,
            0xa => Self::ConnectError,
            0xb => Self::EnhanceYourCalm,
            0xc => Self::InadequateSecurity,
            0xd => Self::Http11Required,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw 32-bit wire representation of this error code.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::NoError => 0x0,
            Self::ProtocolError => 0x1,
            Self::InternalError => 0x2,
            Self::FlowControlError => 0x3,
            Self::SettingsTimeout => 0x4,
            Self::StreamClosed => 0x5,
            Self::FrameSizeError => 0x6,
            Self::RefusedStream => 0x7,
            Self::Cancel => 0x8,
            Self::CompressionError => 0x9,
            Self::ConnectError => 0xa,
            Self::EnhanceYourCalm => 0xb,
            Self::InadequateSecurity => 0xc,
            Self::Http11Required => 0xd,
            Self::Unknown(code) => code,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoError => f.write_str("NO_ERROR"),
            Self::ProtocolError => f.write_str("PROTOCOL_ERROR"),
            Self::InternalError => f.write_str("INTERNAL_ERROR"),
            Self::FlowControlError => f.write_str("FLOW_CONTROL_ERROR"),
            Self::SettingsTimeout => f.write_str("SETTINGS_TIMEOUT"),
            Self::StreamClosed => f.write_str("STREAM_CLOSED"),
            Self::FrameSizeError => f.write_str("FRAME_SIZE_ERROR"),
            Self::RefusedStream => f.write_str("REFUSED_STREAM"),
            Self::Cancel => f.write_str("CANCEL"),
            Self::CompressionError => f.write_str("COMPRESSION_ERROR"),
            Self::ConnectError => f.write_str("CONNECT_ERROR"),
            Self::EnhanceYourCalm => f.write_str("ENHANCE_YOUR_CALM"),
            Self::InadequateSecurity => f.write_str("INADEQUATE_SECURITY"),
            Self::Http11Required => f.write_str("HTTP_1_1_REQUIRED"),
            Self::Unknown(code) => write!(f, "UNKNOWN({code:#x})"),
        }
    }
}

/// Errors produced by HTTP/2 framing, HPACK, validation, and connection state machines.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H2Error {
    /// Input buffer does not yet contain a complete preface or frame.
    Incomplete,
    /// Client connection preface does not match RFC 9113 §3.4.
    InvalidPreface,
    /// Frame payload length violates `max_frame_size` or fixed frame size rules.
    FrameSizeError,
    /// General RFC 9113 protocol violation.
    ProtocolError,
    /// Padding length equals or exceeds remaining frame payload length.
    InvalidPadding,
    /// Stream identifier is invalid for the frame type or violates monotonicity.
    InvalidStreamId,
    /// Frame received for a closed or half-closed remote stream.
    StreamClosed,
    /// Stream refused because concurrency limit was reached.
    RefusedStream,
    /// Flow-control window exhausted or violated.
    FlowControlError,
    /// Flow-control window increment would overflow `2^31 - 1` or was zero.
    WindowOverflow,
    /// Expected a `CONTINUATION` frame for the active header block.
    ContinuationRequired,
    /// Received an unexpected `CONTINUATION` frame without an open header block.
    UnexpectedContinuation,
    /// Exceeded configured `max_continuation_frames` flood limit.
    ContinuationLimitExceeded,
    /// Exceeded configured `max_rst_stream_per_conn` Rapid Reset limit (CVE-2023-44487).
    RapidResetLimitExceeded,
    /// Exceeded configured `max_concurrent_streams` limit.
    MaxConcurrentStreamsExceeded,
    /// Decoded header list size exceeded configured `max_header_list_size`.
    HeaderListTooLarge,
    /// HPACK decoding or compression state error.
    CompressionError,
    /// Invalid HPACK Huffman code or EOS padding.
    InvalidHuffman,
    /// HPACK integer representation overflowed.
    IntegerOverflow,
    /// HPACK static/dynamic table index is zero or out of bounds.
    InvalidTableIndex,
    /// HPACK dynamic table size update appeared mid-block or exceeded protocol max.
    InvalidDynamicTableSizeUpdate,
    /// Missing, duplicate, unknown, or misordered HTTP/2 pseudo-header.
    InvalidPseudoHeader,
    /// Forbidden HTTP/1.x connection-specific header or invalid `te` header.
    ForbiddenHeader,
    /// Invalid HTTP/2 header name (uppercase, empty, or non-tchar).
    InvalidHeaderName,
    /// Invalid HTTP/2 header value (control characters or leading/trailing whitespace).
    InvalidHeaderValue,
    /// Received `DATA` length does not match `content-length` on `END_STREAM` or overflowed it.
    ContentLengthMismatch,
    /// Cleartext HTTP/1.1 `Upgrade: h2c` was rejected by `H2Config::allow_h2c_upgrade`.
    H2cUpgradeDisallowed,
    /// Cleartext HTTP/1.1 `Upgrade: h2c` request is malformed or violates smuggling guards.
    InvalidH2cUpgrade,
    /// `HTTP2-Settings` header is missing, duplicated, invalid base64url, or invalid `SETTINGS`.
    InvalidHttp2Settings,
    /// Error returned by `marbhttp-header-secure`.
    HeaderSecurity(SecureError),
    /// Error returned by `marbhttp-body-secure`.
    Body(SecureBodyError),
    /// Destination buffer is too small for encoding.
    BufferTooSmall,
}

impl H2Error {
    /// Maps this error to its corresponding RFC 9113 §7 [`ErrorCode`].
    #[inline]
    pub const fn error_code(&self) -> ErrorCode {
        match *self {
            Self::FrameSizeError => ErrorCode::FrameSizeError,
            Self::StreamClosed => ErrorCode::StreamClosed,
            Self::RefusedStream | Self::MaxConcurrentStreamsExceeded => ErrorCode::RefusedStream,
            Self::FlowControlError | Self::WindowOverflow => ErrorCode::FlowControlError,
            Self::ContinuationLimitExceeded | Self::RapidResetLimitExceeded => ErrorCode::EnhanceYourCalm,
            Self::CompressionError | Self::InvalidHuffman | Self::IntegerOverflow | Self::InvalidTableIndex | Self::InvalidDynamicTableSizeUpdate => ErrorCode::CompressionError,
            Self::BufferTooSmall => ErrorCode::InternalError,
            _ => ErrorCode::ProtocolError,
        }
    }
}

impl From<SecureError> for H2Error {
    #[inline]
    fn from(err: SecureError) -> Self {
        Self::HeaderSecurity(err)
    }
}

impl From<SecureBodyError> for H2Error {
    #[inline]
    fn from(err: SecureBodyError) -> Self {
        Self::Body(err)
    }
}

impl fmt::Display for H2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Incomplete => f.write_str("incomplete HTTP/2 input"),
            Self::InvalidPreface => f.write_str("invalid HTTP/2 client connection preface"),
            Self::FrameSizeError => f.write_str("HTTP/2 frame size error"),
            Self::ProtocolError => f.write_str("HTTP/2 protocol error"),
            Self::InvalidPadding => f.write_str("HTTP/2 invalid frame padding"),
            Self::InvalidStreamId => f.write_str("HTTP/2 invalid stream identifier"),
            Self::StreamClosed => f.write_str("HTTP/2 stream is closed"),
            Self::RefusedStream => f.write_str("HTTP/2 stream refused"),
            Self::FlowControlError => f.write_str("HTTP/2 flow-control error"),
            Self::WindowOverflow => f.write_str("HTTP/2 flow-control window overflow"),
            Self::ContinuationRequired => f.write_str("HTTP/2 CONTINUATION frame required"),
            Self::UnexpectedContinuation => f.write_str("HTTP/2 unexpected CONTINUATION frame"),
            Self::ContinuationLimitExceeded => f.write_str("HTTP/2 CONTINUATION frame limit exceeded"),
            Self::RapidResetLimitExceeded => f.write_str("HTTP/2 RST_STREAM rate limit exceeded"),
            Self::MaxConcurrentStreamsExceeded => f.write_str("HTTP/2 maximum concurrent streams exceeded"),
            Self::HeaderListTooLarge => f.write_str("HTTP/2 header list exceeds configured limit"),
            Self::CompressionError => f.write_str("HPACK compression error"),
            Self::InvalidHuffman => f.write_str("HPACK invalid Huffman encoding"),
            Self::IntegerOverflow => f.write_str("HPACK integer overflow"),
            Self::InvalidTableIndex => f.write_str("HPACK invalid table index"),
            Self::InvalidDynamicTableSizeUpdate => f.write_str("HPACK invalid dynamic table size update"),
            Self::InvalidPseudoHeader => f.write_str("HTTP/2 invalid pseudo-header"),
            Self::ForbiddenHeader => f.write_str("HTTP/2 forbidden connection-specific header"),
            Self::InvalidHeaderName => f.write_str("HTTP/2 invalid header name"),
            Self::InvalidHeaderValue => f.write_str("HTTP/2 invalid header value"),
            Self::ContentLengthMismatch => f.write_str("HTTP/2 DATA length does not match content-length"),
            Self::H2cUpgradeDisallowed => f.write_str("cleartext HTTP/2 (h2c) upgrade is disallowed by configuration"),
            Self::InvalidH2cUpgrade => f.write_str("invalid HTTP/1.1 h2c upgrade request"),
            Self::InvalidHttp2Settings => f.write_str("invalid or missing HTTP2-Settings header"),
            Self::HeaderSecurity(e) => write!(f, "HTTP/2 header security error: {e}"),
            Self::Body(e) => write!(f, "HTTP/2 body security error: {e}"),
            Self::BufferTooSmall => f.write_str("destination buffer too small"),
        }
    }
}

impl core::error::Error for H2Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::HeaderSecurity(e) => Some(e),
            Self::Body(e) => Some(e),
            _ => None,
        }
    }
}
