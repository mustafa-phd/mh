//! RFC 9114 §8 HTTP/3 error codes, RFC 9204 §8 QPACK error codes,
//! RFC 9000 §20 QUIC transport error codes, and crate error types.

use core::fmt;
use marbhttp_body_secure::SecureBodyError;
use marbhttp_header_secure::SecureError;

/// RFC 9114 §8.1 HTTP/3 and RFC 9204 §8.3 QPACK application error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum H3ErrorCode {
    /// `0x0100`: No error.
    NoError,
    /// `0x0101`: General protocol error.
    GeneralProtocolError,
    /// `0x0102`: Internal error.
    InternalError,
    /// `0x0103`: Stream creation error (e.g. duplicate critical unidirectional stream).
    StreamCreationError,
    /// `0x0104`: Critical stream was closed.
    ClosedCriticalStream,
    /// `0x0105`: Frame not permitted in the current state or reserved HTTP/2 frame type.
    FrameUnexpected,
    /// `0x0106`: Frame failed layout or payload validation.
    FrameError,
    /// `0x0107`: Peer is generating excessive load.
    ExcessiveLoad,
    /// `0x0108`: Stream ID or Push ID was used incorrectly.
    IdError,
    /// `0x0109`: Error in `SETTINGS` frame parameters.
    SettingsError,
    /// `0x010a`: No `SETTINGS` frame received at the beginning of the control stream.
    MissingSettings,
    /// `0x010b`: Server rejected request without processing it (e.g. unsafe 0-RTT).
    RequestRejected,
    /// `0x010c`: Request or response cancelled.
    RequestCancelled,
    /// `0x010d`: Client stream terminated without a fully formed request.
    RequestIncomplete,
    /// `0x010e`: HTTP message was malformed (header or `content-length` mismatch).
    MessageError,
    /// `0x010f`: TCP connection established in response to `CONNECT` was reset/closed.
    ConnectError,
    /// `0x0110`: Requested operation cannot be served over HTTP/3; retry over HTTP/1.1.
    VersionFallback,
    /// `0x0200`: QPACK decompression failed (RFC 9204 §8.3).
    QpackDecompressionFailed,
    /// `0x0201`: QPACK encoder stream error (RFC 9204 §8.3).
    QpackEncoderStreamError,
    /// `0x0202`: QPACK decoder stream error (RFC 9204 §8.3).
    QpackDecoderStreamError,
    /// Extension or unrecognized application error code.
    Unknown(u64),
}

impl H3ErrorCode {
    /// Converts a raw 62-bit HTTP/3 application error code into [`H3ErrorCode`].
    #[inline]
    pub const fn from_u64(code: u64) -> Self {
        match code {
            0x0100 => Self::NoError,
            0x0101 => Self::GeneralProtocolError,
            0x0102 => Self::InternalError,
            0x0103 => Self::StreamCreationError,
            0x0104 => Self::ClosedCriticalStream,
            0x0105 => Self::FrameUnexpected,
            0x0106 => Self::FrameError,
            0x0107 => Self::ExcessiveLoad,
            0x0108 => Self::IdError,
            0x0109 => Self::SettingsError,
            0x010a => Self::MissingSettings,
            0x010b => Self::RequestRejected,
            0x010c => Self::RequestCancelled,
            0x010d => Self::RequestIncomplete,
            0x010e => Self::MessageError,
            0x010f => Self::ConnectError,
            0x0110 => Self::VersionFallback,
            0x0200 => Self::QpackDecompressionFailed,
            0x0201 => Self::QpackEncoderStreamError,
            0x0202 => Self::QpackDecoderStreamError,
            other => Self::Unknown(other),
        }
    }

    /// Converts this [`H3ErrorCode`] into its wire-level `u64` representation.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::NoError => 0x0100,
            Self::GeneralProtocolError => 0x0101,
            Self::InternalError => 0x0102,
            Self::StreamCreationError => 0x0103,
            Self::ClosedCriticalStream => 0x0104,
            Self::FrameUnexpected => 0x0105,
            Self::FrameError => 0x0106,
            Self::ExcessiveLoad => 0x0107,
            Self::IdError => 0x0108,
            Self::SettingsError => 0x0109,
            Self::MissingSettings => 0x010a,
            Self::RequestRejected => 0x010b,
            Self::RequestCancelled => 0x010c,
            Self::RequestIncomplete => 0x010d,
            Self::MessageError => 0x010e,
            Self::ConnectError => 0x010f,
            Self::VersionFallback => 0x0110,
            Self::QpackDecompressionFailed => 0x0200,
            Self::QpackEncoderStreamError => 0x0201,
            Self::QpackDecoderStreamError => 0x0202,
            Self::Unknown(v) => v,
        }
    }
}

/// RFC 9000 §20.1 QUIC transport error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuicTransportErrorCode {
    /// `0x00`: No error.
    NoError,
    /// `0x01`: Internal error.
    InternalError,
    /// `0x02`: Server refused new connection.
    ConnectionRefused,
    /// `0x03`: Flow control limit exceeded.
    FlowControlError,
    /// `0x04`: Stream limit exceeded.
    StreamLimitError,
    /// `0x05`: Frame received in invalid stream state.
    StreamStateError,
    /// `0x06`: Stream final size changed or exceeded.
    FinalSizeError,
    /// `0x07`: Malformed QUIC frame.
    FrameEncodingError,
    /// `0x08`: Invalid transport parameter.
    TransportParameterError,
    /// `0x09`: Connection ID limit exceeded.
    ConnectionIdLimitError,
    /// `0x0a`: Generic QUIC protocol violation.
    ProtocolViolation,
    /// `0x0b`: Invalid address validation token.
    InvalidToken,
    /// `0x0c`: Application error.
    ApplicationError,
    /// `0x0d`: CRYPTO buffer exceeded.
    CryptoBufferExceeded,
    /// `0x0e`: Key update failed.
    KeyUpdateError,
    /// `0x0f`: AEAD confidentiality or integrity limit reached.
    AeadLimitReached,
    /// `0x10`: No viable network path.
    NoViablePath,
    /// `0x0100..=0x01ff`: TLS alert carried as a QUIC CRYPTO_ERROR.
    CryptoError(u8),
    /// Unrecognized transport error code.
    Unknown(u64),
}

impl QuicTransportErrorCode {
    /// Converts a raw QUIC transport error code into [`QuicTransportErrorCode`].
    #[inline]
    pub const fn from_u64(code: u64) -> Self {
        match code {
            0x00 => Self::NoError,
            0x01 => Self::InternalError,
            0x02 => Self::ConnectionRefused,
            0x03 => Self::FlowControlError,
            0x04 => Self::StreamLimitError,
            0x05 => Self::StreamStateError,
            0x06 => Self::FinalSizeError,
            0x07 => Self::FrameEncodingError,
            0x08 => Self::TransportParameterError,
            0x09 => Self::ConnectionIdLimitError,
            0x0a => Self::ProtocolViolation,
            0x0b => Self::InvalidToken,
            0x0c => Self::ApplicationError,
            0x0d => Self::CryptoBufferExceeded,
            0x0e => Self::KeyUpdateError,
            0x0f => Self::AeadLimitReached,
            0x10 => Self::NoViablePath,
            0x0100..=0x01ff => Self::CryptoError((code & 0xff) as u8),
            other => Self::Unknown(other),
        }
    }

    /// Converts this [`QuicTransportErrorCode`] into its wire-level `u64` value.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::NoError => 0x00,
            Self::InternalError => 0x01,
            Self::ConnectionRefused => 0x02,
            Self::FlowControlError => 0x03,
            Self::StreamLimitError => 0x04,
            Self::StreamStateError => 0x05,
            Self::FinalSizeError => 0x06,
            Self::FrameEncodingError => 0x07,
            Self::TransportParameterError => 0x08,
            Self::ConnectionIdLimitError => 0x09,
            Self::ProtocolViolation => 0x0a,
            Self::InvalidToken => 0x0b,
            Self::ApplicationError => 0x0c,
            Self::CryptoBufferExceeded => 0x0d,
            Self::KeyUpdateError => 0x0e,
            Self::AeadLimitReached => 0x0f,
            Self::NoViablePath => 0x10,
            Self::CryptoError(alert) => 0x0100 | (alert as u64),
            Self::Unknown(v) => v,
        }
    }
}

/// Unified error type returned by `marbhttp-h3` QUIC, QPACK, framing, validation, and connection APIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H3Error {
    /// Input buffer does not contain enough bytes to decode the next item.
    Incomplete,
    /// Output buffer does not have enough space to encode the item.
    BufferTooSmall,
    /// QUIC variable-length integer exceeded `2^62 - 1`.
    VarIntOverflow,
    /// QUIC variable-length integer was not encoded in minimal length.
    NonMinimalVarInt,
    /// Malformed QUIC packet header (invalid fixed bit, CID length > 20, or truncated).
    InvalidQuicPacket,
    /// Client Initial datagram was smaller than RFC 9000 §14.1 minimum 1200 bytes.
    InitialDatagramTooSmall,
    /// Attempted to send beyond the RFC 9000 §8.1 3x anti-amplification budget before address validation.
    AntiAmplificationLimit,
    /// TLS ALPN negotiation did not select `h3`.
    InvalidAlpn,
    /// Invalid QUIC encryption-level transition or packet received at wrong encryption level.
    InvalidEncryptionState,
    /// Non-idempotent or disallowed HTTP method received on `0-RTT` early data.
    ZeroRttReplayRejected,
    /// Malformed `CONNECTION_CLOSE` frame.
    InvalidConnectionClose,
    /// Reserved HTTP/2 frame type or unexpected frame on this stream (`H3_FRAME_UNEXPECTED`).
    FrameUnexpected,
    /// Malformed HTTP/3 frame payload or length (`H3_FRAME_ERROR`).
    FrameError,
    /// Frame payload exceeded configured maximum size (`H3_EXCESSIVE_LOAD`).
    FrameTooLarge,
    /// Duplicate critical unidirectional stream (`H3_STREAM_CREATION_ERROR`).
    DuplicateCriticalStream,
    /// Critical unidirectional stream was closed (`H3_CLOSED_CRITICAL_STREAM`).
    ClosedCriticalStream,
    /// First frame on control stream was not `SETTINGS` (`H3_MISSING_SETTINGS`).
    MissingSettings,
    /// Invalid or duplicate `SETTINGS` identifier/value (`H3_SETTINGS_ERROR`).
    SettingsError,
    /// Invalid stream ID or push ID (`H3_ID_ERROR`).
    IdError,
    /// Concurrent request stream limit exceeded (`H3_EXCESSIVE_LOAD`).
    MaxConcurrentStreamsExceeded,
    /// QPACK integer overflow or malformed prefix integer.
    QpackIntegerOverflow,
    /// Invalid RFC 7541/9204 Huffman encoding or embedded EOS.
    InvalidHuffman,
    /// QPACK decompression failed (`QPACK_DECOMPRESSION_FAILED`).
    QpackDecompressionFailed,
    /// QPACK encoder stream instruction error (`QPACK_ENCODER_STREAM_ERROR`).
    QpackEncoderStreamError,
    /// QPACK decoder stream instruction error (`QPACK_DECODER_STREAM_ERROR`).
    QpackDecoderStreamError,
    /// QPACK dynamic table capacity exceeded configured maximum.
    QpackTableCapacityExceeded,
    /// QPACK blocked stream requires an insert count not yet received and exceeds `SETTINGS_QPACK_BLOCKED_STREAMS`.
    QpackBlockedStreamLimit,
    /// Decoded field section exceeded `SETTINGS_MAX_FIELD_SECTION_SIZE` (QPACK bomb guard).
    FieldSectionTooLarge,
    /// Invalid, missing, duplicate, or out-of-order HTTP/3 pseudo-header (`H3_MESSAGE_ERROR`).
    InvalidPseudoHeader,
    /// Invalid HTTP/3 header name (uppercase, empty, or non-token) (`H3_MESSAGE_ERROR`).
    InvalidHeaderName,
    /// Invalid HTTP/3 header value (CTL characters or leading/trailing whitespace) (`H3_MESSAGE_ERROR`).
    InvalidHeaderValue,
    /// Forbidden HTTP/1.1 connection-specific header or invalid `te` header (`H3_MESSAGE_ERROR`).
    ForbiddenHeader,
    /// `DATA` payload length or stream `FIN` did not match `content-length` (`H3_MESSAGE_ERROR`).
    ContentLengthMismatch,
    /// Security violation reported by `marbhttp-header-secure`.
    HeaderSecurity(SecureError),
    /// Body framing violation reported by `marbhttp-body-secure`.
    BodySecurity(SecureBodyError),
    /// QUIC connection is already closed.
    ConnectionClosed,
}

impl H3Error {
    /// Maps this error to the corresponding RFC 9114 / RFC 9204 [`H3ErrorCode`].
    #[inline]
    pub const fn h3_error_code(self) -> H3ErrorCode {
        match self {
            Self::FrameUnexpected => H3ErrorCode::FrameUnexpected,
            Self::FrameError | Self::VarIntOverflow | Self::NonMinimalVarInt => H3ErrorCode::FrameError,
            Self::FrameTooLarge | Self::MaxConcurrentStreamsExceeded | Self::FieldSectionTooLarge => H3ErrorCode::ExcessiveLoad,
            Self::DuplicateCriticalStream => H3ErrorCode::StreamCreationError,
            Self::ClosedCriticalStream => H3ErrorCode::ClosedCriticalStream,
            Self::MissingSettings => H3ErrorCode::MissingSettings,
            Self::SettingsError => H3ErrorCode::SettingsError,
            Self::IdError => H3ErrorCode::IdError,
            Self::ZeroRttReplayRejected => H3ErrorCode::RequestRejected,
            Self::QpackDecompressionFailed | Self::QpackIntegerOverflow | Self::InvalidHuffman | Self::QpackBlockedStreamLimit => H3ErrorCode::QpackDecompressionFailed,
            Self::QpackEncoderStreamError | Self::QpackTableCapacityExceeded => H3ErrorCode::QpackEncoderStreamError,
            Self::QpackDecoderStreamError => H3ErrorCode::QpackDecoderStreamError,
            Self::InvalidPseudoHeader | Self::InvalidHeaderName | Self::InvalidHeaderValue | Self::ForbiddenHeader | Self::ContentLengthMismatch | Self::HeaderSecurity(_) | Self::BodySecurity(_) => {
                H3ErrorCode::MessageError
            }
            Self::Incomplete
            | Self::BufferTooSmall
            | Self::InvalidQuicPacket
            | Self::InitialDatagramTooSmall
            | Self::AntiAmplificationLimit
            | Self::InvalidAlpn
            | Self::InvalidEncryptionState
            | Self::InvalidConnectionClose
            | Self::ConnectionClosed => H3ErrorCode::GeneralProtocolError,
        }
    }
}

impl From<SecureError> for H3Error {
    #[inline]
    fn from(err: SecureError) -> Self {
        Self::HeaderSecurity(err)
    }
}

impl From<SecureBodyError> for H3Error {
    #[inline]
    fn from(err: SecureBodyError) -> Self {
        Self::BodySecurity(err)
    }
}

impl fmt::Display for H3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("incomplete input"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
            Self::VarIntOverflow => f.write_str("QUIC variable-length integer overflow"),
            Self::NonMinimalVarInt => f.write_str("non-minimal QUIC variable-length integer encoding"),
            Self::InvalidQuicPacket => f.write_str("malformed QUIC packet header"),
            Self::InitialDatagramTooSmall => f.write_str("client Initial datagram smaller than 1200 bytes"),
            Self::AntiAmplificationLimit => f.write_str("QUIC 3x anti-amplification budget exceeded"),
            Self::InvalidAlpn => f.write_str("TLS ALPN did not negotiate h3"),
            Self::InvalidEncryptionState => f.write_str("invalid QUIC encryption-level state transition"),
            Self::ZeroRttReplayRejected => f.write_str("unsafe HTTP method rejected on 0-RTT early data"),
            Self::InvalidConnectionClose => f.write_str("malformed QUIC CONNECTION_CLOSE frame"),
            Self::FrameUnexpected => f.write_str("unexpected HTTP/3 frame or reserved HTTP/2 frame type"),
            Self::FrameError => f.write_str("malformed HTTP/3 frame"),
            Self::FrameTooLarge => f.write_str("HTTP/3 frame payload exceeds configured limit"),
            Self::DuplicateCriticalStream => f.write_str("duplicate critical HTTP/3 unidirectional stream"),
            Self::ClosedCriticalStream => f.write_str("critical HTTP/3 unidirectional stream closed"),
            Self::MissingSettings => f.write_str("control stream missing initial SETTINGS frame"),
            Self::SettingsError => f.write_str("invalid HTTP/3 SETTINGS parameter"),
            Self::IdError => f.write_str("invalid HTTP/3 stream or push ID"),
            Self::MaxConcurrentStreamsExceeded => f.write_str("maximum concurrent HTTP/3 streams exceeded"),
            Self::QpackIntegerOverflow => f.write_str("QPACK integer overflow"),
            Self::InvalidHuffman => f.write_str("invalid QPACK Huffman encoding"),
            Self::QpackDecompressionFailed => f.write_str("QPACK decompression failed"),
            Self::QpackEncoderStreamError => f.write_str("QPACK encoder stream error"),
            Self::QpackDecoderStreamError => f.write_str("QPACK decoder stream error"),
            Self::QpackTableCapacityExceeded => f.write_str("QPACK dynamic table capacity exceeded"),
            Self::QpackBlockedStreamLimit => f.write_str("QPACK blocked stream limit exceeded"),
            Self::FieldSectionTooLarge => f.write_str("decoded field section exceeds max size"),
            Self::InvalidPseudoHeader => f.write_str("invalid HTTP/3 pseudo-header"),
            Self::InvalidHeaderName => f.write_str("invalid HTTP/3 header name"),
            Self::InvalidHeaderValue => f.write_str("invalid HTTP/3 header value"),
            Self::ForbiddenHeader => f.write_str("forbidden HTTP/1.1 connection-specific header"),
            Self::ContentLengthMismatch => f.write_str("HTTP/3 DATA length does not match content-length"),
            Self::HeaderSecurity(e) => write!(f, "header security error: {e:?}"),
            Self::BodySecurity(e) => write!(f, "body security error: {e:?}"),
            Self::ConnectionClosed => f.write_str("QUIC connection is closed"),
        }
    }
}

impl core::error::Error for H3Error {}
