//! RFC 9113 HTTP/2 error codes and unified `H2Error` type.

use core::fmt;
use marbhttp_body_secure::SecureBodyError;
use marbhttp_header_secure::SecureError;

macro_rules! define_error_codes {
    ($($(#[$doc:meta])* $variant:ident = $code:literal => $name:literal,)*) => {
        /// HTTP/2 error codes defined in RFC 9113 §7.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ErrorCode {
            $($(#[$doc])* $variant,)*
            /// Unrecognized 32-bit extension error code.
            Unknown(u32),
        }

        impl ErrorCode {
            /// Converts a raw 32-bit wire error code into an [`ErrorCode`].
            #[inline]
            pub const fn from_u32(code: u32) -> Self {
                match code {
                    $($code => Self::$variant,)*
                    other => Self::Unknown(other),
                }
            }

            /// Returns the raw 32-bit wire representation of this error code.
            #[inline]
            pub const fn as_u32(self) -> u32 {
                match self {
                    $(Self::$variant => $code,)*
                    Self::Unknown(code) => code,
                }
            }
        }

        impl fmt::Display for ErrorCode {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match *self {
                    $(Self::$variant => f.write_str($name),)*
                    Self::Unknown(code) => write!(f, "UNKNOWN({code:#x})"),
                }
            }
        }
    };
}

define_error_codes! {
    /// `0x0`: Graceful shutdown.
    NoError = 0x0 => "NO_ERROR",
    /// `0x1`: Protocol error detected.
    ProtocolError = 0x1 => "PROTOCOL_ERROR",
    /// `0x2`: Implementation fault.
    InternalError = 0x2 => "INTERNAL_ERROR",
    /// `0x3`: Flow-control limits exceeded.
    FlowControlError = 0x3 => "FLOW_CONTROL_ERROR",
    /// `0x4`: Settings not acknowledged.
    SettingsTimeout = 0x4 => "SETTINGS_TIMEOUT",
    /// `0x5`: Frame received for closed stream.
    StreamClosed = 0x5 => "STREAM_CLOSED",
    /// `0x6`: Frame size incorrect.
    FrameSizeError = 0x6 => "FRAME_SIZE_ERROR",
    /// `0x7`: Stream not processed.
    RefusedStream = 0x7 => "REFUSED_STREAM",
    /// `0x8`: Stream cancelled.
    Cancel = 0x8 => "CANCEL",
    /// `0x9`: Compression state not updated.
    CompressionError = 0x9 => "COMPRESSION_ERROR",
    /// `0xa`: TCP connection error for CONNECT method.
    ConnectError = 0xa => "CONNECT_ERROR",
    /// `0xb`: Processing capacity exceeded.
    EnhanceYourCalm = 0xb => "ENHANCE_YOUR_CALM",
    /// `0xc`: Negotiated TLS parameters not acceptable.
    InadequateSecurity = 0xc => "INADEQUATE_SECURITY",
    /// `0xd`: Use HTTP/1.1 for the request.
    Http11Required = 0xd => "HTTP_1_1_REQUIRED",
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
    /// Error returned by `marbhttp-header-secure`.
    HeaderSecurity(SecureError),
    /// Error returned by `marbhttp-body-secure`.
    Body(SecureBodyError),
    /// Destination buffer is too small for encoding.
    BufferTooSmall,
    /// `h2c` HTTP/1.1 upgrade is disabled by [`crate::H2Config::allow_h2c_upgrade`].
    H2cUpgradeDisabled,
    /// Invalid HTTP/1.1 `Upgrade: h2c` request or `HTTP2-Settings` header.
    InvalidH2cUpgrade,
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

    const fn static_msg(self) -> Option<&'static str> {
        Some(match self {
            Self::Incomplete => "incomplete HTTP/2 input",
            Self::InvalidPreface => "invalid HTTP/2 client connection preface",
            Self::FrameSizeError => "HTTP/2 frame size error",
            Self::ProtocolError => "HTTP/2 protocol error",
            Self::InvalidPadding => "HTTP/2 invalid frame padding",
            Self::InvalidStreamId => "HTTP/2 invalid stream identifier",
            Self::StreamClosed => "HTTP/2 stream is closed",
            Self::RefusedStream => "HTTP/2 stream refused",
            Self::FlowControlError => "HTTP/2 flow-control error",
            Self::WindowOverflow => "HTTP/2 flow-control window overflow",
            Self::ContinuationRequired => "HTTP/2 CONTINUATION frame required",
            Self::UnexpectedContinuation => "HTTP/2 unexpected CONTINUATION frame",
            Self::ContinuationLimitExceeded => "HTTP/2 CONTINUATION frame limit exceeded",
            Self::RapidResetLimitExceeded => "HTTP/2 RST_STREAM rate limit exceeded",
            Self::MaxConcurrentStreamsExceeded => "HTTP/2 maximum concurrent streams exceeded",
            Self::HeaderListTooLarge => "HTTP/2 header list exceeds configured limit",
            Self::CompressionError => "HPACK compression error",
            Self::InvalidHuffman => "HPACK invalid Huffman encoding",
            Self::IntegerOverflow => "HPACK integer overflow",
            Self::InvalidTableIndex => "HPACK invalid table index",
            Self::InvalidDynamicTableSizeUpdate => "HPACK invalid dynamic table size update",
            Self::InvalidPseudoHeader => "HTTP/2 invalid pseudo-header",
            Self::ForbiddenHeader => "HTTP/2 forbidden connection-specific header",
            Self::InvalidHeaderName => "HTTP/2 invalid header name",
            Self::InvalidHeaderValue => "HTTP/2 invalid header value",
            Self::ContentLengthMismatch => "HTTP/2 DATA length does not match content-length",
            Self::BufferTooSmall => "destination buffer too small",
            Self::H2cUpgradeDisabled => "h2c HTTP/1.1 upgrade is disabled",
            Self::InvalidH2cUpgrade => "invalid h2c HTTP/1.1 upgrade request",
            Self::HeaderSecurity(_) | Self::Body(_) => return None,
        })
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
        if let Some(msg) = self.static_msg() {
            return f.write_str(msg);
        }
        match *self {
            Self::HeaderSecurity(e) => write!(f, "HTTP/2 header security error: {e}"),
            Self::Body(e) => write!(f, "HTTP/2 body security error: {e}"),
            _ => unreachable!(),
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
