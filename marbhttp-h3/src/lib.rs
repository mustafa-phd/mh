//! HTTP/3 framing (RFC 9114), QPACK (RFC 9204), and QUIC packet-header / encryption-level
//! state-machine layer (RFC 9000 / RFC 9001) with zero external runtime dependencies,
//! `no_std` support, and integration with `marbhttp-header-secure`.
//!
//! Enable the optional `tokio-quiche` feature for `TokioQuicheTransport`, the optional pure-Rust `quinn-proto` feature for `QuinnProtoTransport` with [`H3TransportDriver`], or the optional async `quinn` feature for
//! `QuinnH3Connection` in `quinn_async`.
//!
//! # Quickstart: End-to-End 1-RTT HTTP/3 Request + `DATA` Verification
//! ```
//! # fn main() -> Result<(), marbhttp_h3::H3Error> {
//! use marbhttp_h3::*;
//! let mut conn = H3Connection::new_established(H3Config::new());
//! let mut ctrl = Vec::new();
//! UniStreamType::Control.encode(&mut ctrl)?;
//! encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], &mut ctrl)?;
//! let (ty, n0) = conn.open_uni_stream(2, &ctrl)?;
//! assert_eq!(ty, UniStreamType::Control);
//! assert!(matches!(conn.feed_control_frame(&ctrl[n0..])?.0, H3Event::Settings(_)));
//!
//! let (mut enc, mut fs, mut wire) = (QpackEncoder::new(0, true), Vec::new(), Vec::new());
//! enc.encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")], &mut fs, None);
//! encode_h3_frame(&H3Frame::Headers { encoded_field_section: &fs }, &mut wire)?;
//! encode_h3_frame(&H3Frame::Data { payload: b"hello" }, &mut wire)?;
//! let (H3Event::RequestHeaders { stream_id, head, fin, .. }, n1) = conn.feed_request_frame(0, &wire, true)? else { unreachable!() };
//! assert_eq!((stream_id, fin, head.content_length, head.method(conn.header_scratch())), (0, false, Some(5), b"POST".as_slice()));
//! let (H3Event::Data { data, fin, .. }, _) = conn.feed_request_frame(0, &wire[n1..], true)? else { unreachable!() };
//! assert_eq!((data, fin), (b"hello".as_slice(), true));
//! # Ok(())
//! # }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;
#[macro_use]
extern crate marbhttp_header_secure;
macro_rules! ret_if {
    ($cond:expr) => {
        if $cond {
            return;
        }
    };
    ($cond:expr, $ret:expr) => {
        if $cond {
            return $ret;
        }
    };
}
pub mod conn;
mod conn_state;
pub mod masque;
pub mod qlog;
pub mod qpack;
mod qpack_enc;
pub mod quic;
#[cfg(feature = "quinn")]
pub mod quinn_async;
pub mod transport;
pub mod webtransport;
pub(crate) fn default_hash_seed() -> u64 {
    marbhttp_header_secure::_swar::next_intmap_seed()
}
#[inline(always)]
pub(crate) const fn swar_match_u16x4(word: u64, tag: u16) -> u64 {
    let diff = word ^ ((tag as u64).wrapping_mul(0x0001_0001_0001_0001));
    !(diff | ((diff & 0x7fff_7fff_7fff_7fff) + 0x7fff_7fff_7fff_7fff)) & 0x8000_8000_8000_8000
}
#[inline(always)]
pub(crate) fn swar_set_u16x4(word: &mut u64, way: usize, tag: u16) {
    let shift = way * 16;
    *word = (*word & !(0xffffu64 << shift)) | ((tag as u64) << shift);
}
#[inline(always)]
pub(crate) fn eq_diff_eqlen<const LONG_INLINE: bool>(a: &[u8], b: &[u8]) -> u64 {
    let n = a.len();
    if n >= 8 {
        if n <= 16 {
            let (Some(&a0), Some(&b0), Some(&a1), Some(&b1)) = (a.first_chunk::<8>(), b.first_chunk::<8>(), a.last_chunk::<8>(), b.last_chunk::<8>()) else { return 1 };
            return (u64::from_ne_bytes(a0) ^ u64::from_ne_bytes(b0)) | (u64::from_ne_bytes(a1) ^ u64::from_ne_bytes(b1));
        }
        if LONG_INLINE && n <= 32 {
            let (Some(&a0), Some(&b0), Some(&a1), Some(&b1)) = (a.first_chunk::<16>(), b.first_chunk::<16>(), a.last_chunk::<16>(), b.last_chunk::<16>()) else { return 1 };
            let d = (u128::from_ne_bytes(a0) ^ u128::from_ne_bytes(b0)) | (u128::from_ne_bytes(a1) ^ u128::from_ne_bytes(b1));
            return (d as u64) | ((d >> 64) as u64);
        }
        return u64::from(a != b);
    }
    if n >= 4 {
        let (Some(&a0), Some(&b0), Some(&a1), Some(&b1)) = (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) else { return 1 };
        return ((u32::from_ne_bytes(a0) ^ u32::from_ne_bytes(b0)) | (u32::from_ne_bytes(a1) ^ u32::from_ne_bytes(b1))) as u64;
    }
    ret_if!(b.len() != n, 1);
    let (Some(&a0), Some(&b0), Some(&am), Some(&bm), Some(&ae), Some(&be)) = (a.first(), b.first(), a.get(n >> 1), b.get(n >> 1), a.last(), b.last()) else { return u64::from(n != 0) };
    ((a0 ^ b0) | (am ^ bm) | (ae ^ be)) as u64
}
#[inline(always)]
pub(crate) fn eq_bytes_fast(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && eq_diff_eqlen::<true>(a, b) == 0
}
pub(crate) const MAX_WT_STREAMS: u64 = 1u64 << 60;
pub(crate) use marbhttp_header_secure::binary_http::{alloc_boxed_cold, alloc_boxed_slice_cold, write_atomic};
macro_rules! define_u64_enum {
    ($(#[$meta:meta])* pub enum $ty:ident { $($var:ident = $code:literal $(=> $name:literal)?, $doc:literal;)* } $(extra: $(#[$em:meta])* $ev:ident($et:ty), $efp:pat => $efe:expr, $etp:pat => $ete:expr, $edp:pat
        => $ede:expr;)? $(reject $rej:pat => $err:expr;)?) => {
        $(#[$meta])* #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum $ty { $(#[doc = $doc] $var,)* $($(#[$em])* $ev($et),)? #[doc = "Unrecognized wire or extension identifier."] Unknown(u64) }
        impl $ty { #[doc = "Converts this identifier into its wire `u64` value."] #[inline] pub const fn as_u64(self) -> u64 { match self { $(Self::$var => $code,)* $($etp => $ete,)? Self::Unknown(v)
            => v } } define_u64_enum!(@from $(reject $rej => $err;)? { $($var = $code;)* } $($efp => $efe;)?); }
        define_u64_enum!(@disp $ty { $($var $(=> $name)?,)* } $($edp => $ede;)?);
    };
    (@from reject $rej:pat => $err:expr; { $($var:ident = $code:literal;)* }) => {
        #[doc = "Converts a raw wire `u64` value into this enum, rejecting reserved values."]
        #[inline]
        pub const fn from_u64(code: u64) -> Result<Self, crate::error::H3Error> {
            match code { $($code => Ok(Self::$var),)* $rej => Err($err), other => Ok(Self::Unknown(other)) }
        }
    };
    (@from { $($var:ident = $code:literal;)* } $($efp:pat => $efe:expr;)?) => {
        #[doc = "Converts a raw wire `u64` value into this enum."]
        #[inline]
        pub const fn from_u64(code: u64) -> Self {
            match code { $($code => Self::$var,)* $($efp => $efe,)? other => Self::Unknown(other) }
        }
    };
    (@disp $ty:ident { $($var:ident => $name:literal,)+ } $($edp:pat => $ede:expr;)?) => {
        impl core::fmt::Display for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match *self { $(Self::$var => f.write_str($name),)+ $($edp => ($ede)(f),)? Self::Unknown(v) => write!(f, "UNKNOWN({v:#x})") }
            }
        }
    };
    (@disp $ty:ident { $($var:ident,)* }) => {};
}
/// RFC 9114 §8 HTTP/3, RFC 9204 §8 QPACK, and RFC 9000 §20 QUIC error codes and crate error type.
///
/// ```
/// use marbhttp_h3::error::{h3_error_to_wt, wt_error_to_h3, H3Error, H3ErrorCode, H3ErrorScope};
/// assert_eq!(H3Error::MissingSettings.h3_error_code(), H3ErrorCode::MissingSettings);
/// assert_eq!(H3Error::MissingSettings.scope(), H3ErrorScope::Connection);
/// assert_eq!(h3_error_to_wt(wt_error_to_h3(42)), Some(42));
/// ```
pub mod error {
    use core::fmt;
    use marbhttp_header_secure::{SecureError, SinkOverflow};
    define_u64_enum! {
        /// RFC 9114 §8.1 HTTP/3 and RFC 9204 §8.3 QPACK application error codes.
        pub enum H3ErrorCode {
            NoError = 0x0100 => "H3_NO_ERROR", "`0x0100`: No error.";
            GeneralProtocolError = 0x0101 => "H3_GENERAL_PROTOCOL_ERROR", "`0x0101`: General protocol error.";
            InternalError = 0x0102 => "H3_INTERNAL_ERROR", "`0x0102`: Internal error.";
            StreamCreationError = 0x0103 => "H3_STREAM_CREATION_ERROR", "`0x0103`: Stream creation error.";
            ClosedCriticalStream = 0x0104 => "H3_CLOSED_CRITICAL_STREAM", "`0x0104`: Critical stream closed.";
            FrameUnexpected = 0x0105 => "H3_FRAME_UNEXPECTED", "`0x0105`: Unexpected frame or reserved H2 frame.";
            FrameError = 0x0106 => "H3_FRAME_ERROR", "`0x0106`: Malformed frame.";
            ExcessiveLoad = 0x0107 => "H3_EXCESSIVE_LOAD", "`0x0107`: Excessive load.";
            IdError = 0x0108 => "H3_ID_ERROR", "`0x0108`: Invalid stream or push ID.";
            SettingsError = 0x0109 => "H3_SETTINGS_ERROR", "`0x0109`: Invalid SETTINGS.";
            MissingSettings = 0x010a => "H3_MISSING_SETTINGS", "`0x010a`: Missing initial SETTINGS.";
            RequestRejected = 0x010b => "H3_REQUEST_REJECTED", "`0x010b`: Request rejected.";
            RequestCancelled = 0x010c => "H3_REQUEST_CANCELLED", "`0x010c`: Request cancelled.";
            RequestIncomplete = 0x010d => "H3_REQUEST_INCOMPLETE", "`0x010d`: Incomplete request.";
            MessageError = 0x010e => "H3_MESSAGE_ERROR", "`0x010e`: Malformed HTTP message.";
            ConnectError = 0x010f => "H3_CONNECT_ERROR", "`0x010f`: CONNECT tunnel error.";
            VersionFallback = 0x0110 => "H3_VERSION_FALLBACK", "`0x0110`: Retry over HTTP/1.1.";
            QpackDecompressionFailed = 0x0200 => "QPACK_DECOMPRESSION_FAILED", "`0x0200`: QPACK decompression failed.";
            QpackEncoderStreamError = 0x0201 => "QPACK_ENCODER_STREAM_ERROR", "`0x0201`: QPACK encoder stream error.";
            QpackDecoderStreamError = 0x0202 => "QPACK_DECODER_STREAM_ERROR", "`0x0202`: QPACK decoder stream error.";
        }
    }
    impl H3ErrorCode {
        #[doc = "Returns `true` if RFC 9114 §8.1 guarantees the request was not processed and is safe to retry (i.e. [`Self::RequestRejected`])."]
        #[inline]
        pub const fn is_retryable_request_error(self) -> bool {
            matches!(self, Self::RequestRejected)
        }
        #[doc = "Returns `true` if RFC 9114 §8.1 indicates the request cannot be handled over HTTP/3 and should fall back to HTTP/1.1 (i.e. [`Self::VersionFallback`])."]
        #[inline]
        pub const fn requires_version_fallback(self) -> bool {
            matches!(self, Self::VersionFallback)
        }
    }
    define_u64_enum! {
        /// RFC 9000 §20.1 QUIC transport error codes.
        pub enum QuicTransportErrorCode {
            NoError = 0x00 => "NO_ERROR", "`0x00`: No error.";
            InternalError = 0x01 => "INTERNAL_ERROR", "`0x01`: Internal error.";
            ConnectionRefused = 0x02 => "CONNECTION_REFUSED", "`0x02`: Connection refused.";
            FlowControlError = 0x03 => "FLOW_CONTROL_ERROR", "`0x03`: Flow control error.";
            StreamLimitError = 0x04 => "STREAM_LIMIT_ERROR", "`0x04`: Stream limit error.";
            StreamStateError = 0x05 => "STREAM_STATE_ERROR", "`0x05`: Invalid stream state.";
            FinalSizeError = 0x06 => "FINAL_SIZE_ERROR", "`0x06`: Final size error.";
            FrameEncodingError = 0x07 => "FRAME_ENCODING_ERROR", "`0x07`: Malformed QUIC frame.";
            TransportParameterError = 0x08 => "TRANSPORT_PARAMETER_ERROR", "`0x08`: Invalid transport parameter.";
            ConnectionIdLimitError = 0x09 => "CONNECTION_ID_LIMIT_ERROR", "`0x09`: Connection ID limit exceeded.";
            ProtocolViolation = 0x0a => "PROTOCOL_VIOLATION", "`0x0a`: Protocol violation.";
            InvalidToken = 0x0b => "INVALID_TOKEN", "`0x0b`: Invalid token.";
            ApplicationError = 0x0c => "APPLICATION_ERROR", "`0x0c`: Application error.";
            CryptoBufferExceeded = 0x0d => "CRYPTO_BUFFER_EXCEEDED", "`0x0d`: CRYPTO buffer exceeded.";
            KeyUpdateError = 0x0e => "KEY_UPDATE_ERROR", "`0x0e`: Key update failed.";
            AeadLimitReached = 0x0f => "AEAD_LIMIT_REACHED", "`0x0f`: AEAD limit reached.";
            NoViablePath = 0x10 => "NO_VIABLE_PATH", "`0x10`: No viable path.";
        }
        extra: /// `0x0100..=0x01ff`: TLS alert carried as a QUIC CRYPTO_ERROR.
            CryptoError(u8), c @ 0x0100..=0x01ff => Self::CryptoError((c & 0xff) as u8), Self::CryptoError(alert) => 0x0100 | (alert as u64), Self::CryptoError(alert)
                => |f: &mut fmt::Formatter<'_>| write!(f, "CRYPTO_ERROR({alert:#x})");
    }
    #[doc = "First HTTP/3 application error code reserved for WebTransport over HTTP/3 (`0x52e4a40fa8db`)."]
    pub const WT_ERROR_FIRST: u64 = 0x52e4_a40f_a8db;
    #[doc = "Last HTTP/3 application error code reserved for WebTransport over HTTP/3 (`0x52e5ac983162`)."]
    pub const WT_ERROR_LAST: u64 = 0x52e5_ac98_3162;
    #[doc = "Maps a 32-bit WebTransport application error code into its HTTP/3 [`H3ErrorCode`] (skipping RFC 9114 GREASE codepoints `0x1f * N + 0x21`)."]
    #[inline]
    pub const fn wt_error_to_h3(code: u32) -> H3ErrorCode {
        let c = code as u64;
        H3ErrorCode::Unknown(WT_ERROR_FIRST + c + c / 0x1e)
    }
    #[doc = "Maps an HTTP/3 [`H3ErrorCode`] back to a 32-bit WebTransport application error code, returning `None` if out of range or a GREASE codepoint."]
    #[inline]
    pub const fn h3_error_to_wt(code: H3ErrorCode) -> Option<u32> {
        let raw = code.as_u64();
        ret_if!(raw < WT_ERROR_FIRST || raw > WT_ERROR_LAST || (raw - 0x21).is_multiple_of(0x1f), None);
        let shifted = raw - WT_ERROR_FIRST;
        Some((shifted - shifted / 0x1f) as u32)
    }
    /// RFC 9114 / RFC 9204 error scope indicating whether an [`H3Error`] terminates the connection or only a single stream.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H3ErrorScope {
        #[doc = "Connection-level error: endpoint must close the QUIC connection (`CONNECTION_CLOSE`)."]
        Connection,
        #[doc = "Stream-level error: only the affected stream is reset (`RESET_STREAM` / `STOP_SENDING`)."]
        Stream,
        #[doc = "Local or transient operational error (e.g. `Incomplete` input or caller `BufferTooSmall`)."]
        Local,
    }
    macro_rules! define_h3_errors {
        ($($var:ident => ($code:ident, $scope:ident, $msg:literal);)*) => {
            #[doc = "Unified error type returned by `marbhttp-h3` QUIC, QPACK, framing, validation, and connection APIs."]
            #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum H3Error { $(#[doc = $msg] $var,)* #[doc
                = "Security violation reported by `marbhttp-header-secure`."] HeaderSecurity(SecureError) }
            impl H3Error {
                #[doc = "Maps this error to the corresponding RFC 9114 / RFC 9204 [`H3ErrorCode`]."]
                #[inline]
                pub const fn h3_error_code(&self) -> H3ErrorCode {
                    match *self { $(Self::$var => H3ErrorCode::$code,)* Self::HeaderSecurity(_) => H3ErrorCode::MessageError }
                }
                #[doc = "Alias for [`Self::h3_error_code`] matching `marbhttp-h2`'s `H2Error::error_code`."]
                #[inline]
                pub const fn error_code(&self) -> H3ErrorCode { self.h3_error_code() }
                #[doc = "Returns the RFC 9114 / RFC 9204 [`H3ErrorScope`] (`Connection`, `Stream`, or `Local`) for this error."]
                #[inline]
                pub const fn scope(&self) -> H3ErrorScope {
                    match *self { $(Self::$var => H3ErrorScope::$scope,)* Self::HeaderSecurity(_) => H3ErrorScope::Stream }
                }
                #[doc = "Returns `true` if this error requires closing the entire HTTP/3 connection."]
                #[inline]
                pub const fn is_connection_error(&self) -> bool { matches!(self.scope(), H3ErrorScope::Connection) }
                #[doc = "Returns `true` if this error is scoped to a single HTTP/3 stream."]
                #[inline]
                pub const fn is_stream_error(&self) -> bool { matches!(self.scope(), H3ErrorScope::Stream) }
                #[doc = "Returns `true` if this error is a local/transient operational error."]
                #[inline]
                pub const fn is_local_error(&self) -> bool { matches!(self.scope(), H3ErrorScope::Local) }
                #[doc = "Returns `true` if RFC 9114 §8.1 guarantees the request was not processed and is safe to retry (e.g. [`Self::RequestRejected`] or [`Self::ZeroRttReplayRejected`])."]
                #[inline]
                pub const fn is_retryable_request_error(&self) -> bool { self.h3_error_code().is_retryable_request_error() }
                #[doc = "Returns `true` if RFC 9114 §8.1 indicates the request should fall back to HTTP/1.1."]
                #[inline]
                pub const fn requires_version_fallback(&self) -> bool { self.h3_error_code().requires_version_fallback() }
            }
            impl fmt::Display for H3Error { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { match self { $(Self::$var => f.write_str($msg),)* Self::HeaderSecurity(e)
                => write!(f, "HTTP/3 header security error: {e}") } } }
            impl core::error::Error for H3Error { fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { match self { Self::HeaderSecurity(e) => Some(e), _ => None } } }
        };
    }
    define_h3_errors! {
        Incomplete => (GeneralProtocolError, Local, "incomplete input");
        BufferTooSmall => (GeneralProtocolError, Local, "output buffer too small");
        VarIntOverflow => (FrameError, Connection, "QUIC variable-length integer overflow");
        NonMinimalVarInt => (FrameError, Connection, "non-minimal QUIC variable-length integer encoding");
        InvalidQuicPacket => (GeneralProtocolError, Connection, "malformed QUIC packet header");
        InitialDatagramTooSmall => (GeneralProtocolError, Connection, "client Initial datagram smaller than 1200 bytes");
        AntiAmplificationLimit => (GeneralProtocolError, Connection, "QUIC 3x anti-amplification budget exceeded");
        InvalidAlpn => (GeneralProtocolError, Connection, "TLS ALPN did not negotiate h3");
        InvalidEncryptionState => (GeneralProtocolError, Connection, "invalid QUIC encryption-level state transition");
        ZeroRttReplayRejected => (RequestRejected, Stream, "unsafe HTTP method rejected on 0-RTT early data");
        RequestRejected => (RequestRejected, Stream, "HTTP/3 request rejected");
        InvalidConnectionClose => (GeneralProtocolError, Connection, "malformed QUIC CONNECTION_CLOSE frame");
        FrameUnexpected => (FrameUnexpected, Connection, "unexpected HTTP/3 frame or reserved HTTP/2 frame type");
        FrameError => (FrameError, Connection, "malformed HTTP/3 frame");
        FrameTooLarge => (ExcessiveLoad, Connection, "HTTP/3 frame payload exceeds configured limit");
        DuplicateCriticalStream => (StreamCreationError, Connection, "duplicate critical HTTP/3 unidirectional stream");
        StreamCreationError => (StreamCreationError, Connection, "disallowed HTTP/3 unidirectional stream type for peer role");
        ClosedCriticalStream => (ClosedCriticalStream, Connection, "critical HTTP/3 unidirectional stream closed");
        MissingSettings => (MissingSettings, Connection, "control stream missing initial SETTINGS frame");
        SettingsError => (SettingsError, Connection, "invalid HTTP/3 SETTINGS parameter");
        IdError => (IdError, Connection, "invalid HTTP/3 stream or push ID");
        MaxConcurrentStreamsExceeded => (ExcessiveLoad, Connection, "maximum concurrent HTTP/3 streams exceeded");
        QpackIntegerOverflow => (QpackDecompressionFailed, Connection, "QPACK integer overflow");
        InvalidHuffman => (QpackDecompressionFailed, Connection, "invalid QPACK Huffman encoding");
        QpackDecompressionFailed => (QpackDecompressionFailed, Connection, "QPACK decompression failed");
        QpackEncoderStreamError => (QpackEncoderStreamError, Connection, "QPACK encoder stream error");
        QpackDecoderStreamError => (QpackDecoderStreamError, Connection, "QPACK decoder stream error");
        QpackTableCapacityExceeded => (QpackEncoderStreamError, Connection, "QPACK dynamic table capacity exceeded");
        QpackBlockedStreamLimit => (QpackDecompressionFailed, Connection, "QPACK blocked stream limit exceeded");
        FieldSectionTooLarge => (ExcessiveLoad, Stream, "decoded field section exceeds max size");
        InvalidPseudoHeader => (MessageError, Stream, "invalid HTTP/3 pseudo-header");
        InvalidHeaderName => (MessageError, Stream, "invalid HTTP/3 header name");
        InvalidHeaderValue => (MessageError, Stream, "invalid HTTP/3 header value");
        ForbiddenHeader => (MessageError, Stream, "forbidden HTTP/1.1 connection-specific header");
        ContentLengthMismatch => (MessageError, Stream, "HTTP/3 DATA length does not match content-length");
        BodyTooLarge => (MessageError, Stream, "HTTP/3 request body exceeds configured maximum size");
        ControlFrameLimitExceeded => (ExcessiveLoad, Connection, "HTTP/3 control, empty DATA, or informational response flood limit exceeded");
        ConnectionClosed => (GeneralProtocolError, Connection, "QUIC connection is closed");
        StreamStopped => (RequestCancelled, Stream, "peer stopped sending on QUIC stream");
        CapsuleError => (MessageError, Stream, "malformed or invalid HTTP Capsule");
    }
    impl From<SecureError> for H3Error {
        fn from(err: SecureError) -> Self {
            Self::HeaderSecurity(err)
        }
    }
    impl From<SinkOverflow> for H3Error {
        #[inline(always)]
        fn from(_: SinkOverflow) -> Self {
            Self::BufferTooSmall
        }
    }
}
/// RFC 9000 §16 QUIC variable-length integer (`u64` up to `2^62 - 1`) codec.
///
/// ```
/// use marbhttp_h3::varint::{decode_varint_minimal, encode_varint};
/// let mut buf = [0u8; 8];
/// let n = encode_varint(15_293, &mut buf).unwrap();
/// assert_eq!(decode_varint_minimal(&buf[..n]).unwrap(), (15_293, n));
/// ```
pub mod varint {
    use crate::error::H3Error;
    pub use marbhttp_header_secure::varint::{varint_len, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B, MAX_VARINT_4B};
    use marbhttp_header_secure::{varint as shared, ByteSink};
    #[doc = "Largest valid client-initiated bidirectional QUIC stream ID (`2^62 - 4`) for RFC 9114 §5.2 Phase-1 `GOAWAY`."]
    pub const MAX_CLIENT_BIDI_STREAM_ID: u64 = (1u64 << 62) - 4;
    #[inline(always)]
    const fn map_varint_err(e: shared::VarIntError) -> H3Error {
        match e {
            shared::VarIntError::Incomplete => H3Error::Incomplete,
            shared::VarIntError::Overflow => H3Error::VarIntOverflow,
            shared::VarIntError::NonMinimal => H3Error::NonMinimalVarInt,
            shared::VarIntError::BufferTooSmall => H3Error::BufferTooSmall,
            _ => H3Error::VarIntOverflow,
        }
    }
    #[doc = "Decodes an RFC 9000 §16 QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`."]
    #[inline(always)]
    pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), H3Error> {
        shared::decode_varint(buf).map_err(map_varint_err)
    }
    #[doc = "Decodes a QUIC variable-length integer and verifies that it used the minimal-length encoding."]
    #[inline]
    pub fn decode_varint_minimal(buf: &[u8]) -> Result<(u64, usize), H3Error> {
        shared::decode_varint_minimal(buf).map_err(map_varint_err)
    }
    #[doc = "Encodes `v` as an RFC 9000 §16 QUIC variable-length integer into `out`, returning bytes written."]
    #[inline(always)]
    pub fn encode_varint(v: u64, out: &mut [u8]) -> Result<usize, H3Error> {
        if v <= MAX_VARINT_2B {
            if v <= MAX_VARINT_1B {
                *out.first_mut().ok_or(H3Error::BufferTooSmall)? = v as u8;
                return Ok(1);
            }
            *out.first_chunk_mut::<2>().ok_or(H3Error::BufferTooSmall)? = ((v as u16) | 0x4000).to_be_bytes();
            return Ok(2);
        }
        if v <= MAX_VARINT_4B {
            *out.first_chunk_mut::<4>().ok_or(H3Error::BufferTooSmall)? = ((v as u32) | 0x8000_0000).to_be_bytes();
            return Ok(4);
        }
        if v <= MAX_VARINT {
            *out.first_chunk_mut::<8>().ok_or(H3Error::BufferTooSmall)? = (v | 0xc000_0000_0000_0000).to_be_bytes();
            return Ok(8);
        }
        Err(H3Error::VarIntOverflow)
    }
    #[doc = "Encodes `v` as an RFC 9000 §16 QUIC variable-length integer and appends it to any [`ByteSink`]."]
    #[inline(always)]
    pub fn encode_varint_into<S: ByteSink + ?Sized>(v: u64, out: &mut S) -> Result<usize, H3Error> {
        shared::encode_varint_into(v, out).map_err(map_varint_err)
    }
    #[doc = "Alias for [`encode_varint_into`] accepting any [`ByteSink`]."]
    #[inline(always)]
    pub fn encode_varint_vec<S: ByteSink + ?Sized>(v: u64, out: &mut S) -> Result<usize, H3Error> {
        encode_varint_into(v, out)
    }
}
/// RFC 9114 §7 HTTP/3 frame codecs, `SETTINGS` iterator, RFC 9218 [`H3Priority`], and unidirectional stream types.
///
/// ```
/// use marbhttp_h3::frame::{encode_h3_frame, parse_h3_frame, H3Frame};
/// let mut wire = Vec::new();
/// encode_h3_frame(&H3Frame::Data { payload: b"hi" }, &mut wire).unwrap();
/// let (frame, used) = parse_h3_frame(&wire, 1024).unwrap();
/// assert_eq!((frame, used), (H3Frame::Data { payload: b"hi" }, wire.len()));
/// ```
pub mod frame {
    use crate::{
        error::H3Error,
        varint::{decode_varint, encode_varint, encode_varint_vec, varint_len, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B, MAX_VARINT_4B},
    };
    use marbhttp_header_secure::{
        binary_http::{as_dyn_sink, OriginPayloadIter},
        ByteSink,
    };
    define_u64_enum! {
        /// RFC 9114 §7.2 HTTP/3 frame types.
        pub enum H3FrameType {
            Data = 0x00, "`0x00`: Request/response payload bytes.";
            Headers = 0x01, "`0x01`: QPACK-encoded HTTP header or trailer field section.";
            CancelPush = 0x03, "`0x03`: Cancels a server push (`push_id`).";
            Settings = 0x04, "`0x04`: Connection-level configuration parameters.";
            PushPromise = 0x05, "`0x05`: Initiates a server push (`push_id` + field section).";
            GoAway = 0x07, "`0x07`: Graceful connection shutdown.";
            Origin = 0x0c, "`0x0c`: RFC 9412 `ORIGIN` frame advertising authoritative origins.";
            MaxPushId = 0x0d, "`0x0d`: Upper bound on server push IDs.";
            PriorityUpdateRequest = 0x0f0700, "`0x0f0700`: RFC 9218 `PRIORITY_UPDATE` for a request stream.";
            PriorityUpdatePush = 0x0f0701, "`0x0f0701`: RFC 9218 `PRIORITY_UPDATE` for a push stream.";
        }
        reject 0x02 | 0x06 | 0x08 | 0x09 => H3Error::FrameUnexpected;
    }
    define_u64_enum! {
        /// RFC 9114 §7.2.4.1 / RFC 9204 §5 / RFC 9220 §3 / WebTransport HTTP/3 `SETTINGS` parameter identifiers.
        pub enum H3SettingId {
            QpackMaxTableCapacity = 0x01, "`0x01`: `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.";
            MaxFieldSectionSize = 0x06, "`0x06`: `SETTINGS_MAX_FIELD_SECTION_SIZE`.";
            QpackBlockedStreams = 0x07, "`0x07`: `SETTINGS_QPACK_BLOCKED_STREAMS`.";
            EnableConnectProtocol = 0x08, "`0x08`: `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220).";
            H3Datagram = 0x33, "`0x33`: `SETTINGS_H3_DATAGRAM` (RFC 9297).";
            WtInitialMaxData = 0x2b61, "`0x2b61`: `SETTINGS_WT_INITIAL_MAX_DATA` (WebTransport draft-15).";
            WtInitialMaxStreamsUni = 0x2b64, "`0x2b64`: `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` (WebTransport draft-15).";
            WtInitialMaxStreamsBidi = 0x2b65, "`0x2b65`: `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` (WebTransport draft-15).";
            WtMaxSessions = 0x14e9cd29, "`0x14e9cd29`: `SETTINGS_WT_MAX_SESSIONS` (WebTransport draft-15).";
            EnableWebTransport = 0x2b603742, "`0x2b603742`: `SETTINGS_ENABLE_WEBTRANSPORT` (legacy WebTransport over HTTP/3).";
            WtEnabled = 0x2c7cf000, "`0x2c7cf000`: `SETTINGS_WT_ENABLED` (WebTransport draft-15).";
            WebTransportMaxSessions = 0xc671706a, "`0xc671706a`: `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` (legacy WebTransport over HTTP/3).";
        }
        reject 0x02..=0x05 => H3Error::SettingsError;
    }
    define_u64_enum! { /// RFC 9114 §6.2 / RFC 9204 §4.2 / WebTransport HTTP/3 unidirectional stream types.
        pub enum UniStreamType { Control = 0x00, "`0x00`: Control stream."; Push = 0x01, "`0x01`: Push stream."; QpackEncoder = 0x02, "`0x02`: QPACK encoder stream.";
            QpackDecoder = 0x03, "`0x03`: QPACK decoder stream."; WebTransport = 0x54, "`0x54`: WebTransport unidirectional stream."; }
    }
    /// Decoded RFC 9114 §7.1 HTTP/3 frame header (`Type` + `Length`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct H3FrameHeader {
        #[doc = "Frame type."]
        pub frame_type: H3FrameType,
        #[doc = "Payload length in bytes."]
        pub length: u64,
    }
    /// A single HTTP/3 `SETTINGS` identifier/value pair.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct H3Setting {
        #[doc = "Setting identifier."]
        pub id: H3SettingId,
        #[doc = "Setting value."]
        pub value: u64,
    }
    #[doc = "Canonical RFC 9218 §4 HTTP Extensible Priority type alias (`u` urgency `0..=7`, `i` incremental delivery)."]
    pub type H3Priority = marbhttp_header_secure::ExtensiblePriority;
    /// Typed RFC 9114 §7.2 HTTP/3 frame borrowing payload slices directly from input wire bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H3Frame<'a> {
        #[doc = "`DATA` (`0x00`) frame."]
        Data {
            #[doc = "Application payload bytes."]
            payload: &'a [u8],
        },
        #[doc = "`HEADERS` (`0x01`) frame carrying a QPACK-encoded field section."]
        Headers {
            #[doc = "Encoded QPACK field section bytes."]
            encoded_field_section: &'a [u8],
        },
        #[doc = "`CANCEL_PUSH` (`0x03`) frame."]
        CancelPush {
            #[doc = "Push ID being cancelled."]
            push_id: u64,
        },
        #[doc = "`SETTINGS` (`0x04`) frame."]
        Settings {
            #[doc = "Raw VarInt key-value pairs (iterate with [`H3SettingsIter`])."]
            payload: &'a [u8],
        },
        #[doc = "`PUSH_PROMISE` (`0x05`) frame."]
        PushPromise {
            #[doc = "Promised push ID."]
            push_id: u64,
            #[doc = "Encoded QPACK field section bytes."]
            encoded_field_section: &'a [u8],
        },
        #[doc = "`GOAWAY` (`0x07`) frame."]
        GoAway {
            #[doc = "Highest stream ID (from server) or push ID (from client)."]
            id: u64,
        },
        #[doc = "RFC 9412 `ORIGIN` (`0x0c`) frame carrying 16-bit length-prefixed ASCII origins (iterate with [`H3OriginIter`])."]
        Origin {
            #[doc = "Raw 16-bit length-prefixed origin entries."]
            payload: &'a [u8],
        },
        #[doc = "`MAX_PUSH_ID` (`0x0d`) frame."]
        MaxPushId {
            #[doc = "Maximum allowed push ID."]
            push_id: u64,
        },
        #[doc = "RFC 9218 `PRIORITY_UPDATE` (`0x0f0700`) frame for a request stream."]
        PriorityUpdateRequest {
            #[doc = "Prioritized request stream ID."]
            element_id: u64,
            #[doc = "Structured Fields Priority value."]
            priority_field_value: &'a [u8],
        },
        #[doc = "RFC 9218 `PRIORITY_UPDATE` (`0x0f0701`) frame for a push stream."]
        PriorityUpdatePush {
            #[doc = "Prioritized push ID."]
            element_id: u64,
            #[doc = "Structured Fields Priority value."]
            priority_field_value: &'a [u8],
        },
        #[doc = "Unknown / GREASE extension frame to be ignored per RFC 9114 §7.2.8."]
        Unknown {
            #[doc = "Raw frame type identifier."]
            frame_type: u64,
            #[doc = "Raw payload bytes."]
            payload: &'a [u8],
        },
    }
    #[doc = "RFC 9114 §6.2.2 Push unidirectional stream type identifier (`0x01`)."]
    pub const UNI_STREAM_PUSH: u64 = 0x01;
    #[doc = "WebTransport over HTTP/3 unidirectional stream type identifier (`0x54`)."]
    pub const UNI_STREAM_WEBTRANSPORT: u64 = 0x54;
    #[doc = "WebTransport over HTTP/3 bidirectional stream signal identifier (`0x41`)."]
    pub const BIDI_STREAM_WEBTRANSPORT: u64 = 0x41;
    #[doc = "WebTransport over HTTP/3 `WT_SESSION_GONE` (`0x170d7b68`) stream error code."]
    pub const WT_SESSION_GONE: u64 = 0x170d7b68;
    #[doc = "WebTransport over HTTP/3 `WT_BUFFERED_STREAM_REJECTED` (`0x3994bd84`) stream error code."]
    pub const WT_BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;
    #[doc = "RFC 9297 §3.5 `DATAGRAM` HTTP Capsule type identifier (`0x00`)."]
    pub const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
    #[doc = "WebTransport `CLOSE_WEBTRANSPORT_SESSION` capsule type identifier (`0x2843`)."]
    pub const CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION: u64 = 0x2843;
    #[doc = "WebTransport `DRAIN_WEBTRANSPORT_SESSION` capsule type identifier (`0x78ae`)."]
    pub const CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION: u64 = 0x78ae;
    #[doc = "WebTransport draft-15 `WT_MAX_DATA` capsule type identifier (`0x190b4d3d`)."]
    pub const CAPSULE_TYPE_WT_MAX_DATA: u64 = 0x190b_4d3d;
    #[doc = "WebTransport draft-15 `WT_MAX_STREAMS` (bidi) capsule type identifier (`0x190b4d3f`)."]
    pub const CAPSULE_TYPE_WT_MAX_STREAMS_BIDI: u64 = 0x190b_4d3f;
    #[doc = "WebTransport draft-15 `WT_MAX_STREAMS` (uni) capsule type identifier (`0x190b4d40`)."]
    pub const CAPSULE_TYPE_WT_MAX_STREAMS_UNI: u64 = 0x190b_4d40;
    #[doc = "WebTransport draft-15 `WT_DATA_BLOCKED` capsule type identifier (`0x190b4d41`)."]
    pub const CAPSULE_TYPE_WT_DATA_BLOCKED: u64 = 0x190b_4d41;
    #[doc = "WebTransport draft-15 `WT_STREAMS_BLOCKED` (bidi) capsule type identifier (`0x190b4d43`)."]
    pub const CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI: u64 = 0x190b_4d43;
    #[doc = "WebTransport draft-15 `WT_STREAMS_BLOCKED` (uni) capsule type identifier (`0x190b4d44`)."]
    pub const CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI: u64 = 0x190b_4d44;
    #[doc = "Maximum UTF-8 error message length in a `CLOSE_WEBTRANSPORT_SESSION` capsule (`1024` bytes)."]
    pub const MAX_WEBTRANSPORT_CLOSE_MSG_LEN: usize = 1024;
    pub(crate) const CAPSULE_TYPE_WT_MAX_STREAM_DATA_H2: u64 = 0x190b_4d3e;
    pub(crate) const CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED_H2: u64 = 0x190b_4d42;
    /// RFC 9297 §3.2 HTTP Capsule borrowing its payload slice directly from the stream `DATA` buffer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Capsule<'a> {
        #[doc = "RFC 9297 §3.5 `DATAGRAM` (`0x00`) capsule carrying an HTTP Datagram payload."]
        Datagram {
            #[doc = "HTTP Datagram payload bytes."]
            payload: &'a [u8],
        },
        #[doc = "WebTransport `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`) capsule carrying a 32-bit application error code and UTF-8 message."]
        CloseWebTransportSession {
            #[doc = "32-bit application error code."]
            error_code: u32,
            #[doc = "UTF-8 diagnostic message (`<= 1024` bytes)."]
            message: &'a [u8],
        },
        #[doc = "WebTransport `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`) capsule signaling graceful session drain."]
        DrainWebTransportSession,
        #[doc = "WebTransport draft-15 `WT_MAX_DATA` (`0x190b4d3d`) session data limit capsule."]
        WtMaxData {
            #[doc = "Maximum cumulative session data bytes."]
            max_data: u64,
        },
        #[doc = "WebTransport draft-15 `WT_MAX_STREAMS` bidi (`0x190b4d3f`) session bidirectional stream limit capsule."]
        WtMaxStreamsBidi {
            #[doc = "Maximum cumulative peer-initiated bidirectional streams."]
            max_streams: u64,
        },
        #[doc = "WebTransport draft-15 `WT_MAX_STREAMS` uni (`0x190b4d40`) session unidirectional stream limit capsule."]
        WtMaxStreamsUni {
            #[doc = "Maximum cumulative peer-initiated unidirectional streams."]
            max_streams: u64,
        },
        #[doc = "WebTransport draft-15 `WT_DATA_BLOCKED` (`0x190b4d41`) session data-blocked signal capsule."]
        WtDataBlocked {
            #[doc = "Session data limit at which blocking occurred."]
            limit: u64,
        },
        #[doc = "WebTransport draft-15 `WT_STREAMS_BLOCKED` bidi (`0x190b4d43`) capsule."]
        WtStreamsBlockedBidi {
            #[doc = "Bidirectional stream limit at which blocking occurred."]
            limit: u64,
        },
        #[doc = "WebTransport draft-15 `WT_STREAMS_BLOCKED` uni (`0x190b4d44`) capsule."]
        WtStreamsBlockedUni {
            #[doc = "Unidirectional stream limit at which blocking occurred."]
            limit: u64,
        },
        #[doc = "Unknown or extension capsule type (RFC 9297 §3.2: endpoints skip; intermediaries may forward)."]
        Unknown {
            #[doc = "Raw capsule type VarInt identifier."]
            capsule_type: u64,
            #[doc = "Raw capsule value bytes."]
            value: &'a [u8],
        },
    }
    #[doc = "Zero-allocation iterator over `SETTINGS` pairs in a `SETTINGS` frame payload."]
    #[derive(Clone, Copy, Debug)]
    pub struct H3SettingsIter<'a> {
        buf: &'a [u8],
    }
    #[doc = "Zero-allocation iterator over 16-bit big-endian length-prefixed origin entries in an RFC 9412 `ORIGIN` frame payload."]
    #[derive(Clone, Copy, Debug)]
    pub struct H3OriginIter<'a> {
        inner: OriginPayloadIter<'a>,
    }
    impl H3FrameType {
        #[doc = "Returns `true` if `raw` is a reserved HTTP/2 frame type forbidden in HTTP/3."]
        #[inline]
        pub const fn is_reserved_h2(raw: u64) -> bool {
            matches!(raw, 0x02 | 0x06 | 0x08 | 0x09)
        }
        #[doc = "Returns `true` if `raw` matches the RFC 9114 §7.2.8 GREASE formula `0x1f * N + 0x21`."]
        #[inline]
        pub const fn is_grease(raw: u64) -> bool {
            raw >= 0x21 && (raw - 0x21).is_multiple_of(0x1f)
        }
    }
    impl H3FrameHeader {
        #[cold]
        #[inline(never)]
        fn decode_slow(buf: &[u8]) -> Result<(Self, usize), H3Error> {
            let (raw, n1) = decode_varint(buf)?;
            let frame_type = H3FrameType::from_u64(raw)?;
            let (length, n2) = decode_varint(&buf[n1..])?;
            Ok((Self { frame_type, length }, n1 + n2))
        }
        #[cold]
        #[inline(never)]
        fn encode_slow(frame_type: H3FrameType, length: u64, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
            let mut tmp = [0u8; 16];
            let n1 = encode_varint(frame_type.as_u64(), &mut tmp)?;
            let n2 = encode_varint(length, &mut tmp[n1..])?;
            out.try_extend_from_slice(&tmp[..n1 + n2])?;
            Ok(n1 + n2)
        }
        #[doc = "Decodes an HTTP/3 frame header from `buf`, returning `(H3FrameHeader, bytes_consumed)`."]
        #[inline(always)]
        pub fn decode(buf: &[u8]) -> Result<(Self, usize), H3Error> {
            if let &[first, b1, b2, b3, b4, ..] = buf {
                if first <= 1 {
                    let raw = u32::from_be_bytes([b1, b2, b3, b4]);
                    let frame_type = if first == 0 { H3FrameType::Data } else { H3FrameType::Headers };
                    if raw < 0x8000_0000 {
                        ret_if!(raw < 0x4000_0000, Ok((Self { frame_type, length: (raw >> 24) as u64 }, 2)));
                        return Ok((Self { frame_type, length: ((raw >> 16) & 0x3fff) as u64 }, 3));
                    } else if raw < 0xc000_0000 {
                        return Ok((Self { frame_type, length: (raw & 0x3fff_ffff) as u64 }, 5));
                    }
                }
            } else if let &[first, b1, ..] = buf
                && first <= 1
                && b1 < 0x80
            {
                let frame_type = if first == 0 { H3FrameType::Data } else { H3FrameType::Headers };
                ret_if!(b1 < 0x40, Ok((Self { frame_type, length: b1 as u64 }, 2)));
                let &[_, c0, c1, ..] = buf else { return Err(H3Error::Incomplete) };
                return Ok((Self { frame_type, length: (u16::from_be_bytes([c0, c1]) & 0x3fff) as u64 }, 3));
            }
            Self::decode_slow(buf)
        }
        #[doc = "Encodes this frame header directly into `dst`, returning the number of bytes written or [`H3Error::BufferTooSmall`]."]
        #[inline(always)]
        pub fn encode_into_slice(self, dst: &mut [u8]) -> Result<usize, H3Error> {
            if matches!(self.frame_type, H3FrameType::Data | H3FrameType::Headers) && self.length <= MAX_VARINT_4B {
                let ty = u8::from(self.frame_type == H3FrameType::Headers);
                let len = self.length;
                if len <= MAX_VARINT_1B {
                    *dst.first_chunk_mut::<2>().ok_or(H3Error::BufferTooSmall)? = [ty, len as u8];
                    return Ok(2);
                }
                if len <= MAX_VARINT_2B {
                    let b = ((len as u16) | 0x4000).to_be_bytes();
                    *dst.first_chunk_mut::<3>().ok_or(H3Error::BufferTooSmall)? = [ty, b[0], b[1]];
                    return Ok(3);
                }
                let b = ((len as u32) | 0x8000_0000).to_be_bytes();
                *dst.first_chunk_mut::<5>().ok_or(H3Error::BufferTooSmall)? = [ty, b[0], b[1], b[2], b[3]];
                return Ok(5);
            }
            Self::encode_slow(self.frame_type, self.length, &mut marbhttp_header_secure::SliceSink::new(dst))
        }
        #[doc = "Encodes this frame header into `out`, returning the number of bytes written."]
        #[inline(always)]
        pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, H3Error> {
            if matches!(self.frame_type, H3FrameType::Data | H3FrameType::Headers) && self.length <= MAX_VARINT_4B {
                let ty = u8::from(self.frame_type == H3FrameType::Headers);
                let len = self.length;
                if len <= MAX_VARINT_1B {
                    out.try_extend_from_slice(&[ty, len as u8])?;
                    return Ok(2);
                }
                if len <= MAX_VARINT_2B {
                    let b = ((len as u16) | 0x4000).to_be_bytes();
                    out.try_extend_from_slice(&[ty, b[0], b[1]])?;
                    return Ok(3);
                }
                let b = ((len as u32) | 0x8000_0000).to_be_bytes();
                out.try_extend_from_slice(&[ty, b[0], b[1], b[2], b[3]])?;
                return Ok(5);
            }
            Self::encode_slow(self.frame_type, self.length, &mut as_dyn_sink(out))
        }
    }
    impl<'a> H3SettingsIter<'a> {
        #[doc = "Creates a new [`H3SettingsIter`] over `payload`."]
        #[inline]
        pub const fn new(payload: &'a [u8]) -> Self {
            Self { buf: payload }
        }
    }
    impl Iterator for H3SettingsIter<'_> {
        type Item = Result<H3Setting, H3Error>;
        fn next(&mut self) -> Option<Self::Item> {
            (!self.buf.is_empty()).then(|| {
                (|| {
                    let (raw_id, n1) = decode_varint(self.buf).map_err(|_| H3Error::FrameError)?;
                    let id = H3SettingId::from_u64(raw_id)?;
                    let (value, n2) = decode_varint(&self.buf[n1..]).map_err(|_| H3Error::FrameError)?;
                    bail_if!(matches!(id, H3SettingId::EnableConnectProtocol | H3SettingId::H3Datagram | H3SettingId::EnableWebTransport | H3SettingId::WtEnabled) && value > 1, H3Error::SettingsError);
                    self.buf = &self.buf[n1 + n2..];
                    Ok(H3Setting { id, value })
                })()
                .inspect_err(|_| self.buf = &[])
            })
        }
    }
    impl<'a> H3OriginIter<'a> {
        #[doc = "Creates a new [`H3OriginIter`] over `payload`."]
        #[inline]
        pub const fn new(payload: &'a [u8]) -> Self {
            Self { inner: OriginPayloadIter::new(payload) }
        }
    }
    impl<'a> Iterator for H3OriginIter<'a> {
        type Item = Result<&'a [u8], H3Error>;
        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next().map(|r| r.map_err(|_| H3Error::FrameError))
        }
    }
    impl core::iter::FusedIterator for H3OriginIter<'_> {}
    const fn map_origin_err(e: marbhttp_header_secure::origin::OriginEncodeError) -> H3Error {
        match e {
            marbhttp_header_secure::origin::OriginEncodeError::SinkOverflow => H3Error::BufferTooSmall,
            marbhttp_header_secure::origin::OriginEncodeError::OriginTooLong => H3Error::FrameError,
            marbhttp_header_secure::origin::OriginEncodeError::PayloadOverflow => H3Error::FrameTooLarge,
        }
    }
    #[inline(never)]
    fn encode_h3_origin_dyn(origins: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let plen = marbhttp_header_secure::origin::payload_len(origins).map_err(map_origin_err)?;
        let mut hdr = [0u8; 16];
        let hlen = H3FrameHeader { frame_type: H3FrameType::Origin, length: plen as u64 }.encode_into_slice(&mut hdr)?;
        let total = hlen.checked_add(plen).ok_or(H3Error::FrameTooLarge)?;
        out.reserve(total);
        if let Some(dst) = out.try_claim_slice(total) {
            dst[..hlen].copy_from_slice(&hdr[..hlen]);
            marbhttp_header_secure::origin::write_payload_into_slice(origins, &mut dst[hlen..]);
            return Ok(total);
        }
        crate::write_atomic(out, |out| {
            out.try_extend_from_slice(&hdr[..hlen])?;
            marbhttp_header_secure::origin::encode_payload_into(origins, out).map_err(map_origin_err)?;
            Ok(())
        })
    }
    #[doc = "Encodes a slice of origin byte slices into a complete RFC 9412 `ORIGIN` (`0x0c`) HTTP/3 frame in `out` with zero temporary allocations."]
    #[inline(always)]
    pub fn encode_h3_origin<S: ByteSink + ?Sized>(origins: &[&[u8]], out: &mut S) -> Result<usize, H3Error> {
        encode_h3_origin_dyn(origins, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_h3_settings_dyn(settings: &[H3Setting], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let mut plen = 0u64;
        for s in settings {
            bail_if!(
                matches!(s.id, H3SettingId::Unknown(0x02..=0x05))
                    || (matches!(s.id, H3SettingId::EnableConnectProtocol | H3SettingId::H3Datagram | H3SettingId::EnableWebTransport | H3SettingId::WtEnabled) && s.value > 1),
                H3Error::SettingsError
            );
            plen = plen.checked_add(varint_len(s.id.as_u64()).ok_or(H3Error::VarIntOverflow)? as u64 + varint_len(s.value).ok_or(H3Error::VarIntOverflow)? as u64).ok_or(H3Error::FrameTooLarge)?;
        }
        let mut hdr = [0u8; 16];
        let hlen = H3FrameHeader { frame_type: H3FrameType::Settings, length: plen }.encode_into_slice(&mut hdr)?;
        let total = usize::try_from(plen).ok().and_then(|p| hlen.checked_add(p)).ok_or(H3Error::FrameTooLarge)?;
        if total <= 256 {
            let mut stack = [0u8; 256];
            stack[..hlen].copy_from_slice(&hdr[..hlen]);
            let mut off = hlen;
            for s in settings {
                off += encode_varint(s.id.as_u64(), &mut stack[off..])?;
                off += encode_varint(s.value, &mut stack[off..])?;
            }
            out.try_extend_from_slice(&stack[..off])?;
            return Ok(off);
        }
        crate::write_atomic(out, |out| {
            out.try_extend_from_slice(&hdr[..hlen])?;
            for s in settings {
                encode_varint_vec(s.id.as_u64(), out)?;
                encode_varint_vec(s.value, out)?;
            }
            Ok(())
        })
    }
    #[doc = "Encodes a slice of [`H3Setting`] entries into a complete `SETTINGS` HTTP/3 frame in `out` with zero temporary allocations."]
    #[inline(always)]
    pub fn encode_h3_settings<S: ByteSink + ?Sized>(settings: &[H3Setting], out: &mut S) -> Result<usize, H3Error> {
        encode_h3_settings_dyn(settings, &mut as_dyn_sink(out))
    }
    fn decode_single_varint(payload: &[u8]) -> Result<u64, H3Error> {
        decode_varint(payload).ok().filter(|&(_, n)| n == payload.len()).map(|(v, _)| v).ok_or(H3Error::FrameError)
    }
    #[inline(always)]
    fn slice_frame_payload(buf: &[u8], hdr_len: usize, length: u64, max_payload_len: usize) -> Result<(&[u8], usize), H3Error> {
        let payload_len = usize::try_from(length).map_err(|_| H3Error::FrameTooLarge)?;
        bail_if!(payload_len > max_payload_len, H3Error::FrameTooLarge);
        let total = hdr_len.checked_add(payload_len).ok_or(H3Error::FrameTooLarge)?;
        bail_if!(buf.len() < total, H3Error::Incomplete);
        Ok((&buf[hdr_len..total], total))
    }
    #[cold]
    #[inline(never)]
    fn parse_h3_frame_slow(buf: &[u8], max_payload_len: usize, req_only: bool, allow_push: bool) -> Result<(H3Frame<'_>, usize), H3Error> {
        let (raw, n1) = decode_varint(buf)?;
        if !req_only {
            bail_if!(H3FrameType::is_reserved_h2(raw), H3Error::FrameUnexpected);
        }
        let (length, n2) = decode_varint(&buf[n1..])?;
        if req_only {
            bail_if!(matches!(raw, 0x02..=0x04 | 0x06..=0x09 | 0x0c | 0x0d | 0x0f0700 | 0x0f0701) || (raw == 0x05 && !allow_push), H3Error::FrameUnexpected);
        }
        let (payload, total) = slice_frame_payload(buf, n1 + n2, length, max_payload_len)?;
        let frame = match raw {
            0x00 => H3Frame::Data { payload },
            0x01 => H3Frame::Headers { encoded_field_section: payload },
            0x03 => H3Frame::CancelPush { push_id: decode_single_varint(payload)? },
            0x04 => H3Frame::Settings { payload },
            0x05 => {
                let (push_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
                H3Frame::PushPromise { push_id, encoded_field_section: &payload[n..] }
            }
            0x07 => H3Frame::GoAway { id: decode_single_varint(payload)? },
            0x0c => H3Frame::Origin { payload },
            0x0d => H3Frame::MaxPushId { push_id: decode_single_varint(payload)? },
            0x0f0700 | 0x0f0701 => {
                let (element_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
                if raw == 0x0f0700 {
                    H3Frame::PriorityUpdateRequest { element_id, priority_field_value: &payload[n..] }
                } else {
                    H3Frame::PriorityUpdatePush { element_id, priority_field_value: &payload[n..] }
                }
            }
            frame_type => H3Frame::Unknown { frame_type, payload },
        };
        Ok((frame, total))
    }
    #[inline(always)]
    fn finish_frame_fast<'a>(buf: &'a [u8], pl: usize, hl: usize, max_payload_len: usize, mk: impl FnOnce(&'a [u8]) -> H3Frame<'a>) -> Result<(H3Frame<'a>, usize), H3Error> {
        if pl <= max_payload_len.min(buf.len() - hl) {
            let total = hl + pl;
            return Ok((mk(&buf[hl..total]), total));
        }
        Err(if pl > max_payload_len { H3Error::FrameTooLarge } else { H3Error::Incomplete })
    }
    #[inline(always)]
    fn parse_h3_frame_fast<const REQ_ONLY: bool>(buf: &[u8], max_payload_len: usize, allow_push: bool) -> Result<(H3Frame<'_>, usize), H3Error> {
        if buf.len() >= 6 {
            let b0 = buf[0];
            if b0 == 0 {
                let w = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                let v4 = w ^ 0x8000_0000;
                if v4 < 0x4000_0000 {
                    return finish_frame_fast(buf, v4 as usize, 5, max_payload_len, |payload| H3Frame::Data { payload });
                } else if w < 0x4000_0000 {
                    return finish_frame_fast(buf, (w >> 24) as usize, 2, max_payload_len, |payload| H3Frame::Data { payload });
                } else if w < 0x8000_0000 {
                    return finish_frame_fast(buf, ((w >> 16) & 0x3fff) as usize, 3, max_payload_len, |payload| H3Frame::Data { payload });
                }
                return parse_h3_frame_slow(buf, max_payload_len, REQ_ONLY, allow_push);
            }
            if b0 == 1 {
                let b1 = buf[1];
                if b1 < 0x40 {
                    return finish_frame_fast(buf, b1 as usize, 2, max_payload_len, |encoded_field_section| H3Frame::Headers { encoded_field_section });
                } else if b1 < 0x80 {
                    return finish_frame_fast(buf, (((b1 & 0x3f) as usize) << 8) | (buf[2] as usize), 3, max_payload_len, |encoded_field_section| H3Frame::Headers { encoded_field_section });
                }
            } else if b0 < 64 && b0 > 0x0d && buf[1] < 0x40 {
                return finish_frame_fast(buf, buf[1] as usize, 2, max_payload_len, |payload| H3Frame::Unknown { frame_type: b0 as u64, payload });
            } else if (64..0x80).contains(&b0) {
                let raw = (((b0 & 0x3f) as u64) << 8) | (buf[1] as u64);
                ret_if!(raw > 0x0d && buf[2] < 0x40, finish_frame_fast(buf, buf[2] as usize, 3, max_payload_len, |payload| H3Frame::Unknown { frame_type: raw, payload }));
            }
        }
        parse_h3_frame_slow(buf, max_payload_len, REQ_ONLY, allow_push)
    }
    #[inline(always)]
    pub(crate) fn parse_h3_request_frame(buf: &[u8], max_payload_len: usize, allow_push: bool) -> Result<(H3Frame<'_>, usize), H3Error> {
        parse_h3_frame_fast::<true>(buf, max_payload_len, allow_push)
    }
    #[doc = "Parses a single HTTP/3 frame from `buf`, enforcing `max_payload_len` and rejecting reserved H2 frame types."]
    #[inline(always)]
    pub fn parse_h3_frame(buf: &[u8], max_payload_len: usize) -> Result<(H3Frame<'_>, usize), H3Error> {
        parse_h3_frame_fast::<false>(buf, max_payload_len, true)
    }
    #[inline(never)]
    fn encode_h3_frame_dyn(frame: &H3Frame<'_>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let (hdr, payload) = H3FrameHeaderBuf::for_frame(frame)?;
        crate::write_atomic(out, |out| {
            out.try_extend_from_slice(hdr.as_bytes())?;
            if !payload.is_empty() {
                out.try_extend_from_slice(payload)?;
            }
            Ok(())
        })
    }
    #[doc = "Encodes a typed [`H3Frame`] into `out`, returning the number of bytes written."]
    #[inline(always)]
    pub fn encode_h3_frame<S: ByteSink + ?Sized>(frame: &H3Frame<'_>, out: &mut S) -> Result<usize, H3Error> {
        encode_h3_frame_dyn(frame, &mut as_dyn_sink(out))
    }
    /// Stack-allocated HTTP/3 frame header prefix buffer (`<= 24` bytes) for zero-copy vectored output.
    ///
    /// Encodes the frame `Type` and `Length` varints (plus any leading varint identifier such as `push_id` or `element_id`) onto the stack so callers can emit `(header_bytes, payload_slice)`
    /// directly without copying large `DATA` or `HEADERS` payloads into an intermediate heap buffer.
    ///
    /// ```
    /// use marbhttp_h3::frame::{encode_h3_frame, H3Frame, H3FrameHeaderBuf};
    ///
    /// let payload = b"zero-copy payload";
    /// let frame = H3Frame::Data { payload };
    /// let (hdr, body) = H3FrameHeaderBuf::for_frame(&frame).unwrap();
    /// let mut contiguous = Vec::new();
    /// encode_h3_frame(&frame, &mut contiguous).unwrap();
    /// let [h, p] = hdr.as_slices(body);
    /// assert_eq!([h, p].concat(), contiguous);
    /// ```
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct H3FrameHeaderBuf {
        buf: [u8; Self::MAX_LEN],
        len: u8,
    }
    impl H3FrameHeaderBuf {
        /// Maximum encoded prefix length in bytes (`Type` + `Length` + optional leading varint ID = `3 * 8`).
        pub const MAX_LEN: usize = 24;
        #[doc = "Encodes an [`H3FrameHeader`] (`Type` + `Length`) into a stack-allocated [`H3FrameHeaderBuf`]."]
        #[inline]
        pub fn encode_header(header: H3FrameHeader) -> Result<Self, H3Error> {
            let mut buf = [0u8; Self::MAX_LEN];
            let len = header.encode_into_slice(&mut buf)?;
            Ok(Self { buf, len: len as u8 })
        }
        #[doc = "Encodes an HTTP/3 `DATA` (`0x00`) frame header for `payload_len` bytes onto the stack."]
        #[inline]
        pub fn encode_data_header(payload_len: u64) -> Result<Self, H3Error> {
            Self::encode_header(H3FrameHeader { frame_type: H3FrameType::Data, length: payload_len })
        }
        #[doc = "Encodes an HTTP/3 `HEADERS` (`0x01`) frame header for `encoded_len` bytes onto the stack."]
        #[inline]
        pub fn encode_headers_header(encoded_len: u64) -> Result<Self, H3Error> {
            Self::encode_header(H3FrameHeader { frame_type: H3FrameType::Headers, length: encoded_len })
        }
        fn encode_varint_prefixed(frame_type: H3FrameType, id: u64, tail_len: usize) -> Result<Self, H3Error> {
            let id_len = varint_len(id).ok_or(H3Error::VarIntOverflow)?;
            let payload_len = (id_len as u64).checked_add(tail_len as u64).ok_or(H3Error::FrameTooLarge)?;
            let mut buf = [0u8; Self::MAX_LEN];
            let mut pos = encode_varint(frame_type.as_u64(), &mut buf)?;
            pos += encode_varint(payload_len, &mut buf[pos..])?;
            pos += encode_varint(id, &mut buf[pos..])?;
            Ok(Self { buf, len: pos as u8 })
        }
        /// Splits any typed [`H3Frame`] into a stack-allocated header prefix and its borrowed payload slice (`no_std`-compatible, zero heap allocations, zero payload copies).
        #[inline]
        pub fn for_frame<'a>(frame: &H3Frame<'a>) -> Result<(Self, &'a [u8]), H3Error> {
            let (ty, id, payload) = match *frame {
                H3Frame::Data { payload } => (H3FrameType::Data, None, payload),
                H3Frame::Headers { encoded_field_section: p } => (H3FrameType::Headers, None, p),
                H3Frame::Settings { payload } => (H3FrameType::Settings, None, payload),
                H3Frame::Origin { payload } => (H3FrameType::Origin, None, payload),
                H3Frame::CancelPush { push_id } => (H3FrameType::CancelPush, Some(push_id), &[][..]),
                H3Frame::GoAway { id } => (H3FrameType::GoAway, Some(id), &[][..]),
                H3Frame::MaxPushId { push_id } => (H3FrameType::MaxPushId, Some(push_id), &[][..]),
                H3Frame::PushPromise { push_id, encoded_field_section: p } => (H3FrameType::PushPromise, Some(push_id), p),
                H3Frame::PriorityUpdateRequest { element_id, priority_field_value: p } => (H3FrameType::PriorityUpdateRequest, Some(element_id), p),
                H3Frame::PriorityUpdatePush { element_id, priority_field_value: p } => (H3FrameType::PriorityUpdatePush, Some(element_id), p),
                H3Frame::Unknown { frame_type, payload } => {
                    bail_if!(H3FrameType::is_reserved_h2(frame_type), H3Error::FrameUnexpected);
                    (H3FrameType::Unknown(frame_type), None, payload)
                }
            };
            let hdr = match id {
                Some(id) => Self::encode_varint_prefixed(ty, id, payload.len())?,
                None => Self::encode_header(H3FrameHeader { frame_type: ty, length: payload.len() as u64 })?,
            };
            Ok((hdr, payload))
        }
        #[doc = "Returns the encoded frame header prefix bytes."]
        #[inline(always)]
        pub const fn as_bytes(&self) -> &[u8] {
            self.buf.split_at(self.len as usize).0
        }
        #[doc = "Returns the encoded frame header prefix length in bytes."]
        #[inline(always)]
        pub const fn len(&self) -> usize {
            self.len as usize
        }
        #[doc = "Returns `true` if the encoded prefix length is zero."]
        #[inline(always)]
        pub const fn is_empty(&self) -> bool {
            self.len == 0
        }
        /// Returns the `[header_bytes, payload]` slice pair for `no_std` vectored writers.
        #[inline(always)]
        pub const fn as_slices<'a>(&'a self, payload: &'a [u8]) -> [&'a [u8]; 2] {
            [self.as_bytes(), payload]
        }
        /// Returns the `[IoSlice(header_bytes), IoSlice(payload)]` pair for `std::io::Write::write_vectored`.
        #[cfg(feature = "std")]
        #[inline(always)]
        pub fn as_io_slices<'a>(&'a self, payload: &'a [u8]) -> [std::io::IoSlice<'a>; 2] {
            [std::io::IoSlice::new(self.as_bytes()), std::io::IoSlice::new(payload)]
        }
    }
    impl AsRef<[u8]> for H3FrameHeaderBuf {
        #[inline(always)]
        fn as_ref(&self) -> &[u8] {
            self.as_bytes()
        }
    }
    #[cfg(feature = "std")]
    fn write_all_io_slices<W: std::io::Write + ?Sized>(mut bufs: &mut [std::io::IoSlice<'_>], writer: &mut W) -> std::io::Result<usize> {
        let mut total = 0usize;
        while !bufs.is_empty() {
            while let Some(first) = bufs.first()
                && first.is_empty()
            {
                bufs = &mut bufs[1..];
            }
            if bufs.is_empty() {
                break;
            }
            match writer.write_vectored(bufs) {
                Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "failed to write whole HTTP/3 frame")),
                Ok(n) => {
                    total = total.saturating_add(n);
                    std::io::IoSlice::advance_slices(&mut bufs, n);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(total)
    }
    /// Writes a typed [`H3Frame`] to `writer` using vectored [`std::io::IoSlice`] I/O without copying the frame payload into an intermediate buffer, returning total wire bytes written.
    ///
    /// ```
    /// use marbhttp_h3::frame::{encode_h3_frame, write_h3_frame_vectored, H3Frame};
    ///
    /// let frame = H3Frame::Data { payload: b"vectored-body" };
    /// let mut vectored = Vec::new();
    /// let n = write_h3_frame_vectored(&frame, &mut vectored).unwrap();
    /// let mut contiguous = Vec::new();
    /// encode_h3_frame(&frame, &mut contiguous).unwrap();
    /// assert_eq!((n, vectored), (contiguous.len(), contiguous));
    /// ```
    #[cfg(feature = "std")]
    pub fn write_h3_frame_vectored<W: std::io::Write + ?Sized>(frame: &H3Frame<'_>, writer: &mut W) -> std::io::Result<usize> {
        let (hdr, payload) = H3FrameHeaderBuf::for_frame(frame).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let mut slices = hdr.as_io_slices(payload);
        let active = if payload.is_empty() { &mut slices[..1] } else { &mut slices[..] };
        write_all_io_slices(active, writer)
    }
    /// Writes a single HTTP/3 `DATA` frame whose payload is spread across `chunks` using vectored [`std::io::IoSlice`] I/O without concatenating the payload chunks, returning total wire bytes written.
    #[cfg(feature = "std")]
    pub fn write_h3_data_vectored<W: std::io::Write + ?Sized>(chunks: &[std::io::IoSlice<'_>], writer: &mut W) -> std::io::Result<usize> {
        let mut payload_len = 0u64;
        for chunk in chunks {
            payload_len = payload_len.checked_add(chunk.len() as u64).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, H3Error::FrameTooLarge))?;
        }
        let hdr = H3FrameHeaderBuf::encode_data_header(payload_len).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        if chunks.len() <= 8 {
            let mut stack = [std::io::IoSlice::new(&[]); 9];
            stack[0] = std::io::IoSlice::new(hdr.as_bytes());
            for (i, chunk) in chunks.iter().enumerate() {
                stack[i + 1] = *chunk;
            }
            return write_all_io_slices(&mut stack[..chunks.len() + 1], writer);
        }
        let mut vec = alloc::vec::Vec::with_capacity(chunks.len() + 1);
        vec.push(std::io::IoSlice::new(hdr.as_bytes()));
        vec.extend_from_slice(chunks);
        write_all_io_slices(&mut vec, writer)
    }
    impl UniStreamType {
        #[doc = "Returns `true` if this stream type is critical (`Control`, `QpackEncoder`, `QpackDecoder`)."]
        #[inline]
        pub const fn is_critical(self) -> bool {
            matches!(self, Self::Control | Self::QpackEncoder | Self::QpackDecoder)
        }
        #[doc = "Returns `true` if `raw` matches the RFC 9114 §6.2.3 GREASE unidirectional stream formula `0x1f * N + 0x21`."]
        #[inline]
        pub const fn is_grease(raw: u64) -> bool {
            H3FrameType::is_grease(raw)
        }
        #[doc = "Decodes a unidirectional stream type VarInt from `buf`."]
        #[inline]
        pub fn decode(buf: &[u8]) -> Result<(Self, usize), H3Error> {
            decode_varint(buf).map(|(raw, n)| (Self::from_u64(raw), n))
        }
        #[doc = "Encodes this unidirectional stream type VarInt into `out`."]
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, H3Error> {
            encode_varint_vec(self.as_u64(), out)
        }
    }
    #[doc = "Decodes an RFC 9297 §2.1 HTTP/3 Datagram (`Quarter Stream ID` VarInt + payload), returning `(client_bidi_stream_id, payload)`."]
    #[inline]
    pub fn decode_h3_datagram(buf: &[u8]) -> Result<(u64, &[u8]), H3Error> {
        let (q, n) = decode_varint(buf).map_err(|_| H3Error::FrameError)?;
        Ok((q.checked_mul(4).filter(|&s| s <= MAX_VARINT).ok_or(H3Error::IdError)?, &buf[n..]))
    }
    #[doc = "Computes the maximum HTTP/3 datagram payload size in bytes for a given QUIC `DATAGRAM` frame limit and client-initiated bidirectional `stream_id`, accounting for the Quarter Stream ID VarInt header."]
    #[inline]
    pub const fn h3_max_datagram_payload_size(max_quic_datagram: usize, stream_id: u64) -> Option<usize> {
        ret_if!((stream_id & 0x03) != 0 || stream_id > MAX_VARINT, None);
        let Some(q_len) = varint_len(stream_id >> 2) else { return None };
        max_quic_datagram.checked_sub(q_len)
    }
    #[inline(never)]
    fn encode_h3_datagram_dyn(stream_id: u64, payload: &[u8], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        bail_if!((stream_id & 0x03) != 0 || stream_id > MAX_VARINT, H3Error::IdError);
        crate::write_atomic(out, |out| {
            encode_varint_vec(stream_id >> 2, out)?;
            out.try_extend_from_slice(payload)?;
            Ok(())
        })
    }
    #[doc = "Encodes an RFC 9297 §2.1 HTTP/3 Datagram (`Quarter Stream ID` VarInt + `payload`) for a client-initiated bidirectional `stream_id`."]
    #[inline(always)]
    pub fn encode_h3_datagram<S: ByteSink + ?Sized>(stream_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
        encode_h3_datagram_dyn(stream_id, payload, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn encode_wt_stream_hdr(prefix: u64, session_id: u64, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        bail_if!((session_id & 0x03) != 0 || session_id > MAX_VARINT, H3Error::IdError);
        let mut hdr = [0u8; 16];
        let n1 = encode_varint(prefix, &mut hdr)?;
        let n2 = encode_varint(session_id, &mut hdr[n1..])?;
        out.try_extend_from_slice(&hdr[..n1 + n2])?;
        Ok(n1 + n2)
    }
    #[inline]
    fn decode_wt_stream_hdr(buf: &[u8], expected: u64, mismatch_err: H3Error) -> Result<(u64, usize), H3Error> {
        let (ty, n1) = decode_varint(buf)?;
        bail_if!(ty != expected, mismatch_err);
        let (session_id, n2) = decode_varint(&buf[n1..])?;
        bail_if!((session_id & 0x03) != 0, H3Error::IdError);
        Ok((session_id, n1 + n2))
    }
    #[doc = "Encodes a WebTransport unidirectional stream header (`0x54` + `session_id` VarInt) into `out`."]
    #[inline(always)]
    pub fn encode_webtransport_uni_header<S: ByteSink + ?Sized>(session_id: u64, out: &mut S) -> Result<usize, H3Error> {
        encode_wt_stream_hdr(UNI_STREAM_WEBTRANSPORT, session_id, &mut as_dyn_sink(out))
    }
    #[doc = "Decodes a WebTransport unidirectional stream header (`0x54` + `session_id` VarInt), returning `(session_id, bytes_consumed)`."]
    #[inline]
    pub fn decode_webtransport_uni_header(buf: &[u8]) -> Result<(u64, usize), H3Error> {
        decode_wt_stream_hdr(buf, UNI_STREAM_WEBTRANSPORT, H3Error::StreamCreationError)
    }
    #[doc = "Encodes a WebTransport bidirectional stream signal header (`0x41` + `session_id` VarInt) into `out`."]
    #[inline(always)]
    pub fn encode_webtransport_bidi_header<S: ByteSink + ?Sized>(session_id: u64, out: &mut S) -> Result<usize, H3Error> {
        encode_wt_stream_hdr(BIDI_STREAM_WEBTRANSPORT, session_id, &mut as_dyn_sink(out))
    }
    #[doc = "Decodes a WebTransport bidirectional stream signal header (`0x41` + `session_id` VarInt), returning `(session_id, bytes_consumed)`."]
    #[inline]
    pub fn decode_webtransport_bidi_header(buf: &[u8]) -> Result<(u64, usize), H3Error> {
        decode_wt_stream_hdr(buf, BIDI_STREAM_WEBTRANSPORT, H3Error::FrameUnexpected)
    }
    #[doc = "Decodes a `CLOSE_WEBTRANSPORT_SESSION` capsule value (`u32` error code + UTF-8 message)."]
    #[inline]
    pub fn decode_close_webtransport_session(payload: &[u8]) -> Result<(u32, &[u8]), H3Error> {
        bail_if!(payload.len() < 4 || payload.len() > 4 + MAX_WEBTRANSPORT_CLOSE_MSG_LEN, H3Error::FrameError);
        let msg = &payload[4..];
        bail_if!(core::str::from_utf8(msg).is_err(), H3Error::FrameError);
        Ok((u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]), msg))
    }
    #[doc = "Encodes a WebTransport `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`) capsule into `out`."]
    #[inline]
    pub fn encode_close_webtransport_session<S: ByteSink + ?Sized>(error_code: u32, message: &[u8], out: &mut S) -> Result<usize, H3Error> {
        encode_capsule(&Capsule::CloseWebTransportSession { error_code, message }, out)
    }
    #[doc = "Encodes a WebTransport `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`) capsule into `out`."]
    #[inline]
    pub fn encode_drain_webtransport_session<S: ByteSink + ?Sized>(out: &mut S) -> Result<usize, H3Error> {
        encode_capsule(&Capsule::DrainWebTransportSession, out)
    }
    impl<'a> Capsule<'a> {
        #[doc = "Returns the wire VarInt capsule type identifier."]
        #[inline]
        pub const fn capsule_type(&self) -> u64 {
            match *self {
                Self::Datagram { .. } => CAPSULE_TYPE_DATAGRAM,
                Self::CloseWebTransportSession { .. } => CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION,
                Self::DrainWebTransportSession => CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION,
                Self::WtMaxData { .. } => CAPSULE_TYPE_WT_MAX_DATA,
                Self::WtMaxStreamsBidi { .. } => CAPSULE_TYPE_WT_MAX_STREAMS_BIDI,
                Self::WtMaxStreamsUni { .. } => CAPSULE_TYPE_WT_MAX_STREAMS_UNI,
                Self::WtDataBlocked { .. } => CAPSULE_TYPE_WT_DATA_BLOCKED,
                Self::WtStreamsBlockedBidi { .. } => CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI,
                Self::WtStreamsBlockedUni { .. } => CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI,
                Self::Unknown { capsule_type, .. } => capsule_type,
            }
        }
        #[doc = "Returns the borrowed capsule value/payload slice (or diagnostic message for `CloseWebTransportSession`, empty for control/flow-control capsules)."]
        #[inline]
        pub const fn payload(&self) -> &'a [u8] {
            match *self {
                Self::Datagram { payload } => payload,
                Self::CloseWebTransportSession { message, .. } => message,
                Self::DrainWebTransportSession
                | Self::WtMaxData { .. }
                | Self::WtMaxStreamsBidi { .. }
                | Self::WtMaxStreamsUni { .. }
                | Self::WtDataBlocked { .. }
                | Self::WtStreamsBlockedBidi { .. }
                | Self::WtStreamsBlockedUni { .. } => &[],
                Self::Unknown { value, .. } => value,
            }
        }
        #[doc = "Returns `true` if this capsule has an unrecognized type."]
        #[inline]
        pub const fn is_unknown(&self) -> bool {
            matches!(self, Self::Unknown { .. })
        }
    }
    #[inline]
    fn decode_capsule_varint(value: &[u8]) -> Result<u64, H3Error> {
        decode_varint(value).ok().filter(|&(_, n)| n == value.len()).map(|(v, _)| v).ok_or(H3Error::CapsuleError)
    }
    #[inline]
    fn make_capsule(capsule_type: u64, value: &[u8]) -> Capsule<'_> {
        if capsule_type == CAPSULE_TYPE_DATAGRAM {
            Capsule::Datagram { payload: value }
        } else {
            Capsule::Unknown { capsule_type, value }
        }
    }
    #[inline]
    fn make_wt_capsule(capsule_type: u64, value: &[u8]) -> Result<Capsule<'_>, H3Error> {
        match capsule_type {
            CAPSULE_TYPE_DATAGRAM => Ok(Capsule::Datagram { payload: value }),
            CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION => decode_close_webtransport_session(value).map(|(error_code, message)| Capsule::CloseWebTransportSession { error_code, message }),
            CAPSULE_TYPE_DRAIN_WEBTRANSPORT_SESSION => {
                bail_if!(!value.is_empty(), H3Error::FrameError);
                Ok(Capsule::DrainWebTransportSession)
            }
            CAPSULE_TYPE_WT_MAX_DATA => Ok(Capsule::WtMaxData { max_data: decode_capsule_varint(value)? }),
            CAPSULE_TYPE_WT_MAX_STREAMS_BIDI => Ok(Capsule::WtMaxStreamsBidi { max_streams: decode_capsule_varint(value)? }),
            CAPSULE_TYPE_WT_MAX_STREAMS_UNI => Ok(Capsule::WtMaxStreamsUni { max_streams: decode_capsule_varint(value)? }),
            CAPSULE_TYPE_WT_DATA_BLOCKED => Ok(Capsule::WtDataBlocked { limit: decode_capsule_varint(value)? }),
            CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI | CAPSULE_TYPE_WT_STREAMS_BLOCKED_UNI => {
                let limit = decode_capsule_varint(value)?;
                bail_if!(limit > crate::MAX_WT_STREAMS, H3Error::CapsuleError);
                Ok(if capsule_type == CAPSULE_TYPE_WT_STREAMS_BLOCKED_BIDI { Capsule::WtStreamsBlockedBidi { limit } } else { Capsule::WtStreamsBlockedUni { limit } })
            }
            CAPSULE_TYPE_WT_MAX_STREAM_DATA_H2 | CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED_H2 => Err(H3Error::CapsuleError),
            _ => Ok(Capsule::Unknown { capsule_type, value }),
        }
    }
    #[inline(always)]
    const fn map_capsule_err(e: marbhttp_header_secure::capsule::CapsuleCodecError) -> H3Error {
        match e {
            marbhttp_header_secure::capsule::CapsuleCodecError::Incomplete => H3Error::Incomplete,
            marbhttp_header_secure::capsule::CapsuleCodecError::TooLarge => H3Error::FrameTooLarge,
            marbhttp_header_secure::capsule::CapsuleCodecError::VarIntOverflow => H3Error::VarIntOverflow,
            marbhttp_header_secure::capsule::CapsuleCodecError::BufferTooSmall => H3Error::BufferTooSmall,
            _ => H3Error::FrameError,
        }
    }
    #[doc = "Decodes a single RFC 9297 §3.2 HTTP Capsule (`Type` VarInt + `Length` VarInt + `Value`) from `buf`, leaving non-`DATAGRAM` protocol extensions as [`Capsule::Unknown`]."]
    #[inline]
    pub fn decode_capsule(buf: &[u8], max_capsule_len: usize) -> Result<(Capsule<'_>, usize), H3Error> {
        let (ty, value, total) = marbhttp_header_secure::capsule::decode_raw_capsule(buf, max_capsule_len).map_err(map_capsule_err)?;
        Ok((make_capsule(ty, value), total))
    }
    #[doc = "Decodes a single HTTP Capsule on a WebTransport session stream, parsing WebTransport session and flow-control capsules and rejecting HTTP/2-only WebTransport capsule IDs."]
    #[inline]
    pub fn decode_webtransport_capsule(buf: &[u8], max_capsule_len: usize) -> Result<(Capsule<'_>, usize), H3Error> {
        let (ty, value, total) = marbhttp_header_secure::capsule::decode_raw_capsule(buf, max_capsule_len).map_err(map_capsule_err)?;
        Ok((make_wt_capsule(ty, value)?, total))
    }
    #[inline]
    pub(crate) fn capsule_wire_parts<'a>(capsule: &Capsule<'a>, varint_buf: &mut [u8; 8]) -> Result<(u64, usize, &'a [u8]), H3Error> {
        let (ty, prefix_len, payload) = match *capsule {
            Capsule::CloseWebTransportSession { error_code, message } => {
                bail_if!(message.len() > MAX_WEBTRANSPORT_CLOSE_MSG_LEN || core::str::from_utf8(message).is_err(), H3Error::FrameError);
                varint_buf[..4].copy_from_slice(&error_code.to_be_bytes());
                (CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION, 4usize, message)
            }
            Capsule::WtMaxData { max_data: v }
            | Capsule::WtMaxStreamsBidi { max_streams: v }
            | Capsule::WtMaxStreamsUni { max_streams: v }
            | Capsule::WtDataBlocked { limit: v }
            | Capsule::WtStreamsBlockedBidi { limit: v }
            | Capsule::WtStreamsBlockedUni { limit: v } => {
                let n = encode_varint(v, varint_buf)?;
                (capsule.capsule_type(), n, &[][..])
            }
            _ => (capsule.capsule_type(), 0usize, capsule.payload()),
        };
        bail_if!(ty > MAX_VARINT, H3Error::VarIntOverflow);
        Ok((ty, prefix_len, payload))
    }
    /// Encodes an HTTP/3 `DATA` frame header + RFC 9297 Capsule type/length/prefix into `hdr_buf`,
    /// returning `(hdr_len, cap_wire_len, trailing_payload)` for zero-copy streaming by both `H3TransportDriver` and `QuinnH3Connection`.
    #[inline]
    pub(crate) fn encode_capsule_data_prefix<'a>(capsule: &Capsule<'a>, hdr_buf: &mut [u8; 40]) -> Result<(usize, usize, &'a [u8]), H3Error> {
        let mut varint_buf = [0u8; 8];
        let (ty, prefix_len, payload) = capsule_wire_parts(capsule, &mut varint_buf)?;
        let cap_val_len = prefix_len.checked_add(payload.len()).ok_or(H3Error::VarIntOverflow)?;
        let cap_wire_len =
            varint_len(ty).ok_or(H3Error::VarIntOverflow)?.checked_add(varint_len(cap_val_len as u64).ok_or(H3Error::VarIntOverflow)?).and_then(|v| v.checked_add(cap_val_len)).ok_or(H3Error::FrameTooLarge)?;
        let mut sink = marbhttp_header_secure::SliceSink::new(hdr_buf);
        H3FrameHeader { frame_type: H3FrameType::Data, length: cap_wire_len as u64 }.encode(&mut sink)?;
        encode_varint_vec(ty, &mut sink)?;
        encode_varint_vec(cap_val_len as u64, &mut sink)?;
        if prefix_len > 0 {
            marbhttp_header_secure::ByteSink::try_extend_from_slice(&mut sink, &varint_buf[..prefix_len]).map_err(|_| H3Error::BufferTooSmall)?;
        }
        Ok((sink.as_slice().len(), cap_wire_len, payload))
    }
    #[inline(never)]
    fn encode_capsule_dyn(capsule: &Capsule<'_>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let mut varint_buf = [0u8; 8];
        let (ty, prefix_len, payload) = capsule_wire_parts(capsule, &mut varint_buf)?;
        marbhttp_header_secure::capsule::encode_raw_capsule_parts(ty, &varint_buf[..prefix_len], payload, out).map_err(map_capsule_err)
    }
    #[doc = "Encodes an RFC 9297 §3.2 [`Capsule`] directly into any [`ByteSink`] with zero intermediate heap allocations."]
    #[inline(always)]
    pub fn encode_capsule<S: ByteSink + ?Sized>(capsule: &Capsule<'_>, out: &mut S) -> Result<usize, H3Error> {
        encode_capsule_dyn(capsule, &mut as_dyn_sink(out))
    }
    marbhttp_header_secure::define_capsule_reader!(
        "Bounded streaming RFC 9297 §3.2 HTTP Capsule reader reassembling capsules across incremental `H3Event::Data` slices.",
        "Verifies that no truncated trailing capsule bytes remain at stream end (`fin`).",
        "Feeds an incremental stream `DATA` slice, invoking `on_capsule` for each complete generic RFC 9297 [`Capsule`] and returning the count decoded.",
        Capsule<'_>,
        H3Error,
        H3Error::Incomplete,
        map_capsule_err,
        make_capsule
    );
    impl CapsuleReader {
        #[doc = "Feeds an incremental WebTransport session `DATA` slice, parsing WebTransport session and flow-control capsules and rejecting HTTP/2-only WebTransport capsule IDs."]
        pub fn feed_webtransport(&mut self, chunk: &[u8], mut on_capsule: impl FnMut(Capsule<'_>)) -> Result<usize, H3Error> {
            self.inner.feed(chunk, map_capsule_err, |ty, payload| {
                on_capsule(make_wt_capsule(ty, payload)?);
                Ok(())
            })
        }
    }
}
/// RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman codec delegating to `marbhttp-header-secure`.
///
/// ```
/// use marbhttp_h3::huffman::{huffman_decode, huffman_encode};
/// let (mut enc, mut dec) = (Vec::new(), Vec::new());
/// huffman_encode(b"www.example.com", &mut enc);
/// huffman_decode(&enc, &mut dec, 64).unwrap();
/// assert_eq!(dec, b"www.example.com");
/// ```
pub mod huffman {
    use crate::error::H3Error;
    use alloc::vec::Vec;
    use marbhttp_header_secure::huffman as shared;
    pub use marbhttp_header_secure::huffman::{huffman_encode, huffman_encode_into, huffman_encoded_len};
    #[inline(always)]
    pub(crate) const fn map_huff_err(e: shared::HuffmanError) -> H3Error {
        match e {
            shared::HuffmanError::OutputTooLarge => H3Error::FieldSectionTooLarge,
            _ => H3Error::InvalidHuffman,
        }
    }
    #[doc = "Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`."]
    #[inline(always)]
    pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H3Error> {
        shared::huffman_decode(input, out, max_out_len).map_err(map_huff_err)
    }
}
/// RFC 9114 §4.2/§4.3 & RFC 9220 HTTP/3 header validation integrated with `marbhttp-header-secure`.
///
/// ```
/// use marbhttp_h3::{qpack::QpackScratch, validate::validate_h3_request, SecureConfig};
/// let mut sc = QpackScratch::new();
/// for (k, v) in [(b":method".as_slice(), b"GET".as_slice()), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")] {
///     sc.push(k, v);
/// }
/// let head = validate_h3_request(&sc, &SecureConfig::new()).unwrap();
/// assert_eq!(head.method(&sc), b"GET");
/// ```
pub mod validate {
    pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};
    mod inner {
        marbhttp_header_secure::define_binary_http_validate!(
            "HTTP/3",
            H3RequestHead,
            H3ResponseHead,
            crate::qpack::QpackScratch,
            crate::error::H3Error,
            true,
            false,
            _,
            validate_h3_response,
            validate_h3_trailers,
            |sc: &crate::qpack::QpackScratch| sc.validation_provenance()
        );
        #[cold]
        #[inline(never)]
        pub(super) fn validate_with_priority_slow(sc: &crate::qpack::QpackScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<(H3RequestHead, Option<marbhttp_header_secure::Span>), crate::error::H3Error> {
            marbhttp_header_secure::binary_http::validate_request_ex::<true, false, true>(sc.headers(), sc.buffer(), sc.validation_provenance(), cfg).map(|h| (H3RequestHead::from(h), h.priority)).map_err(map_err)
        }
        pub(crate) fn map_bin_err(e: marbhttp_header_secure::binary_http::BinaryHttpError) -> crate::error::H3Error {
            map_err(e)
        }
    }
    pub(crate) use inner::map_bin_err;
    pub use inner::{validate_h3_response, validate_h3_trailers, H3RequestHead, H3ResponseHead};
    #[doc = "Validates a decoded HTTP/3 request field section per RFC 9114 §4.3.1 & `marbhttp-header-secure`."]
    #[inline(always)]
    pub fn validate_h3_request(sc: &crate::qpack::QpackScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<H3RequestHead, crate::error::H3Error> {
        if let Some((h, _)) = sc.try_fast_request(cfg) {
            return Ok(H3RequestHead::from(h));
        }
        inner::validate_with_priority_slow(sc, cfg).map(|(h, _)| h)
    }
    #[inline(always)]
    pub(crate) fn validate_h3_request_with_priority(sc: &crate::qpack::QpackScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<(H3RequestHead, Option<marbhttp_header_secure::Span>), crate::error::H3Error> {
        if let Some((h, _)) = sc.try_fast_request(cfg) {
            return Ok((H3RequestHead::from(h), None));
        }
        inner::validate_with_priority_slow(sc, cfg)
    }
    /// Validates a decoded HTTP/3 response field section per RFC 9114 §4.3.2 & `marbhttp-header-secure`, extracting the optional RFC 9218 §8 `Priority` header (ignoring malformed values per RFC 9218 §4/§8)
    /// in a single pass.
    #[inline]
    pub fn validate_h3_response_with_priority(sc: &crate::qpack::QpackScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<(H3ResponseHead, Option<crate::H3Priority>), crate::error::H3Error> {
        marbhttp_header_secure::binary_http::validate_response_ex::<true, true>(sc.headers(), sc.buffer(), sc.validation_provenance(), cfg).map(|(h, prio)| (H3ResponseHead::from(h), prio)).map_err(map_bin_err)
    }
    #[doc = "Validates a decoded HTTP/3 trailing header block and enforces an explicit RFC 9110 §6.5.1 `Trailer` field-name allowlist in O(N + M) expected time."]
    pub fn validate_h3_trailers_allowlist(sc: &crate::qpack::QpackScratch, cfg: &marbhttp_header_secure::SecureConfig, allowed_names: &[&[u8]]) -> Result<(), crate::error::H3Error> {
        validate_h3_trailers(sc, cfg)?;
        marbhttp_header_secure::binary_http::validate_trailers_allowlist(sc.headers(), sc.buffer(), allowed_names).map_err(map_bin_err)
    }
}
pub use conn::{GoAwayStreamDisposition, H3Config, H3Connection, H3Event, H3Role, PeerSettings};
pub use conn_state::{H3PriorityScheduler, WtFlowControlState};
pub use error::{h3_error_to_wt, wt_error_to_h3, H3Error, H3ErrorCode, H3ErrorScope, QuicTransportErrorCode, WT_ERROR_FIRST, WT_ERROR_LAST};
pub use frame::*;
pub use huffman::{huffman_decode, huffman_encode, huffman_encode_into, huffman_encoded_len};
pub use marbhttp_header_secure::early_data::{
    can_retry_after_425, is_idempotent_method, is_safe_method, EarlyData, EarlyDataDecision, EarlyDataError, EarlyDataPolicy, EarlyDataRequest, TooEarlyReason, EARLY_DATA_HEADER_NAME, TOO_EARLY_H2_H3_HEADERS,
    TOO_EARLY_STATUS,
};
pub use marbhttp_header_secure::{is_forbidden_trailer_name, BoundedVecSink, ByteSink, ExtensiblePriority, Header, HeaderMap, RequestHead, ResponseHead, SecureConfig, SecureError, SinkOverflow, SliceSink, Span};
pub use masque::*;
pub use qlog::*;
pub use qpack::*;
pub use quic::*;
#[cfg(feature = "quinn")]
pub use quinn_async::{
    QuinnH3BidiStream, QuinnH3Capsule, QuinnH3Connection, QuinnH3Error, QuinnH3Headers, QuinnH3MasqueTunnel, QuinnH3RecvStream, QuinnH3RequestHeaders, QuinnH3ResponseHeaders, QuinnH3SendStream, QuinnH3StreamFrame,
    QuinnH3UniStream, QuinnH3WebTransportBidiRecvStream, QuinnH3WebTransportBidiSendStream, QuinnH3WebTransportBidiStream, QuinnH3WebTransportSession, QuinnH3WebTransportUniSendStream, QuinnH3WebTransportUniStream,
    WebTransportSession, ZeroRttSettingsCache,
};
#[cfg(feature = "tokio-quiche")]
pub use transport::TokioQuicheTransport;
pub use transport::{H3TransportDriver, QuicTransport, TransportEvent};
#[cfg(feature = "quinn-proto")]
pub use transport::{QuinnProtoError, QuinnProtoTransmit, QuinnProtoTransport};
pub use validate::{validate_h3_request, validate_h3_response, validate_h3_response_with_priority, validate_h3_trailers, validate_h3_trailers_allowlist, Framing, H3RequestHead, H3ResponseHead, RequestMethod};
pub use varint::*;
pub use webtransport::*;
#[doc = "Alias for [`Framing`] for cross-crate disambiguation with `marbhttp-body::Framing`."]
pub type H3Framing = Framing;
#[doc = "Alias for [`Capsule`] matching `marbhttp-h2::H2Capsule`."]
pub type H3Capsule<'a> = Capsule<'a>;
#[doc = "Alias for [`CapsuleReader`] matching `marbhttp-h2::H2CapsuleReader`."]
pub type H3CapsuleReader = CapsuleReader;
