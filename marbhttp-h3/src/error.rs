//! RFC 9114 §8 HTTP/3, RFC 9204 §8 QPACK, and RFC 9000 §20 QUIC error codes and crate error type.

use core::fmt;
use marbhttp_header_secure::SecureError;

macro_rules! define_wire_codes {
    ($(#[$meta:meta])* pub enum $ty:ident { $($var:ident = $code:literal, $doc:literal;)* } $(extra: $(#[$em:meta])* $ev:ident($et:ty), $efp:pat => $efe:expr, $etp:pat => $ete:expr;)?) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $ty { $(#[doc = $doc] $var,)* $($(#[$em])* $ev($et),)? /// Unrecognized wire error code.
            Unknown(u64) }
        impl $ty {
            /// Converts a raw wire `u64` error code into this enum.
            #[inline]
            pub const fn from_u64(code: u64) -> Self { match code { $($code => Self::$var,)* $($efp => $efe,)? other => Self::Unknown(other) } }
            /// Converts this error code into its wire-level `u64` value.
            #[inline]
            pub const fn as_u64(self) -> u64 { match self { $(Self::$var => $code,)* $($etp => $ete,)? Self::Unknown(v) => v } }
        }
    };
}

define_wire_codes! {
    /// RFC 9114 §8.1 HTTP/3 and RFC 9204 §8.3 QPACK application error codes.
    pub enum H3ErrorCode {
        NoError = 0x0100, "`0x0100`: No error."; GeneralProtocolError = 0x0101, "`0x0101`: General protocol error."; InternalError = 0x0102, "`0x0102`: Internal error.";
        StreamCreationError = 0x0103, "`0x0103`: Stream creation error."; ClosedCriticalStream = 0x0104, "`0x0104`: Critical stream closed.";
        FrameUnexpected = 0x0105, "`0x0105`: Unexpected frame or reserved H2 frame."; FrameError = 0x0106, "`0x0106`: Malformed frame.";
        ExcessiveLoad = 0x0107, "`0x0107`: Excessive load."; IdError = 0x0108, "`0x0108`: Invalid stream or push ID."; SettingsError = 0x0109, "`0x0109`: Invalid SETTINGS.";
        MissingSettings = 0x010a, "`0x010a`: Missing initial SETTINGS."; RequestRejected = 0x010b, "`0x010b`: Request rejected."; RequestCancelled = 0x010c, "`0x010c`: Request cancelled.";
        RequestIncomplete = 0x010d, "`0x010d`: Incomplete request."; MessageError = 0x010e, "`0x010e`: Malformed HTTP message."; ConnectError = 0x010f, "`0x010f`: CONNECT tunnel error.";
        VersionFallback = 0x0110, "`0x0110`: Retry over HTTP/1.1."; QpackDecompressionFailed = 0x0200, "`0x0200`: QPACK decompression failed.";
        QpackEncoderStreamError = 0x0201, "`0x0201`: QPACK encoder stream error."; QpackDecoderStreamError = 0x0202, "`0x0202`: QPACK decoder stream error.";
    }
}

define_wire_codes! {
    /// RFC 9000 §20.1 QUIC transport error codes.
    pub enum QuicTransportErrorCode {
        NoError = 0x00, "`0x00`: No error."; InternalError = 0x01, "`0x01`: Internal error."; ConnectionRefused = 0x02, "`0x02`: Connection refused.";
        FlowControlError = 0x03, "`0x03`: Flow control error."; StreamLimitError = 0x04, "`0x04`: Stream limit error."; StreamStateError = 0x05, "`0x05`: Invalid stream state.";
        FinalSizeError = 0x06, "`0x06`: Final size error."; FrameEncodingError = 0x07, "`0x07`: Malformed QUIC frame."; TransportParameterError = 0x08, "`0x08`: Invalid transport parameter.";
        ConnectionIdLimitError = 0x09, "`0x09`: Connection ID limit exceeded."; ProtocolViolation = 0x0a, "`0x0a`: Protocol violation."; InvalidToken = 0x0b, "`0x0b`: Invalid token.";
        ApplicationError = 0x0c, "`0x0c`: Application error."; CryptoBufferExceeded = 0x0d, "`0x0d`: CRYPTO buffer exceeded."; KeyUpdateError = 0x0e, "`0x0e`: Key update failed.";
        AeadLimitReached = 0x0f, "`0x0f`: AEAD limit reached."; NoViablePath = 0x10, "`0x10`: No viable path.";
    }
    extra: /// `0x0100..=0x01ff`: TLS alert carried as a QUIC CRYPTO_ERROR.
        CryptoError(u8), c @ 0x0100..=0x01ff => Self::CryptoError((c & 0xff) as u8), Self::CryptoError(alert) => 0x0100 | (alert as u64);
}

macro_rules! define_h3_errors {
    ($($var:ident => ($code:ident, $msg:literal);)*) => {
        /// Unified error type returned by `marbhttp-h3` QUIC, QPACK, framing, validation, and connection APIs.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum H3Error { $(#[doc = $msg] $var,)* /// Security violation reported by `marbhttp-header-secure`.
            HeaderSecurity(SecureError) }
        impl H3Error {
            /// Maps this error to the corresponding RFC 9114 / RFC 9204 [`H3ErrorCode`].
            #[inline]
            pub const fn h3_error_code(self) -> H3ErrorCode { match self { $(Self::$var => H3ErrorCode::$code,)* Self::HeaderSecurity(_) => H3ErrorCode::MessageError } }
        }
        impl fmt::Display for H3Error {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self { $(Self::$var => f.write_str($msg),)* Self::HeaderSecurity(e) => write!(f, "header security error: {e:?}") }
            }
        }
    };
}

define_h3_errors! {
    Incomplete => (GeneralProtocolError, "incomplete input"); BufferTooSmall => (GeneralProtocolError, "output buffer too small");
    VarIntOverflow => (FrameError, "QUIC variable-length integer overflow"); NonMinimalVarInt => (FrameError, "non-minimal QUIC variable-length integer encoding");
    InvalidQuicPacket => (GeneralProtocolError, "malformed QUIC packet header"); InitialDatagramTooSmall => (GeneralProtocolError, "client Initial datagram smaller than 1200 bytes");
    AntiAmplificationLimit => (GeneralProtocolError, "QUIC 3x anti-amplification budget exceeded"); InvalidAlpn => (GeneralProtocolError, "TLS ALPN did not negotiate h3");
    InvalidEncryptionState => (GeneralProtocolError, "invalid QUIC encryption-level state transition"); ZeroRttReplayRejected => (RequestRejected, "unsafe HTTP method rejected on 0-RTT early data");
    InvalidConnectionClose => (GeneralProtocolError, "malformed QUIC CONNECTION_CLOSE frame"); FrameUnexpected => (FrameUnexpected, "unexpected HTTP/3 frame or reserved HTTP/2 frame type");
    FrameError => (FrameError, "malformed HTTP/3 frame"); FrameTooLarge => (ExcessiveLoad, "HTTP/3 frame payload exceeds configured limit");
    DuplicateCriticalStream => (StreamCreationError, "duplicate critical HTTP/3 unidirectional stream"); ClosedCriticalStream => (ClosedCriticalStream, "critical HTTP/3 unidirectional stream closed");
    MissingSettings => (MissingSettings, "control stream missing initial SETTINGS frame"); SettingsError => (SettingsError, "invalid HTTP/3 SETTINGS parameter");
    IdError => (IdError, "invalid HTTP/3 stream or push ID"); MaxConcurrentStreamsExceeded => (ExcessiveLoad, "maximum concurrent HTTP/3 streams exceeded");
    QpackIntegerOverflow => (QpackDecompressionFailed, "QPACK integer overflow"); InvalidHuffman => (QpackDecompressionFailed, "invalid QPACK Huffman encoding");
    QpackDecompressionFailed => (QpackDecompressionFailed, "QPACK decompression failed"); QpackEncoderStreamError => (QpackEncoderStreamError, "QPACK encoder stream error");
    QpackDecoderStreamError => (QpackDecoderStreamError, "QPACK decoder stream error"); QpackTableCapacityExceeded => (QpackEncoderStreamError, "QPACK dynamic table capacity exceeded");
    QpackBlockedStreamLimit => (QpackDecompressionFailed, "QPACK blocked stream limit exceeded"); FieldSectionTooLarge => (ExcessiveLoad, "decoded field section exceeds max size");
    InvalidPseudoHeader => (MessageError, "invalid HTTP/3 pseudo-header"); InvalidHeaderName => (MessageError, "invalid HTTP/3 header name");
    InvalidHeaderValue => (MessageError, "invalid HTTP/3 header value"); ForbiddenHeader => (MessageError, "forbidden HTTP/1.1 connection-specific header");
    ContentLengthMismatch => (MessageError, "HTTP/3 DATA length does not match content-length"); BodyTooLarge => (MessageError, "HTTP/3 request body exceeds configured max_body");
    ConnectionClosed => (GeneralProtocolError, "QUIC connection is closed");
}

impl From<SecureError> for H3Error {
    #[inline]
    fn from(err: SecureError) -> Self {
        Self::HeaderSecurity(err)
    }
}
impl core::error::Error for H3Error {}
