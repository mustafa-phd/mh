//! Zero-dependency, `no_std`-capable HTTP/3 (RFC 9114), QPACK (RFC 9204), and QUIC
//! packet & encryption-level lifecycle (RFC 9000 / RFC 9001) engine integrated with
//! `marbhttp-header-secure`.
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
#[macro_use]
extern crate marbhttp_header_secure;

pub mod conn;
pub mod qpack;

#[inline(always)]
pub(crate) fn write_atomic<S: marbhttp_header_secure::ByteSink + ?Sized, F: FnOnce(&mut S) -> Result<(), error::H3Error>>(out: &mut S, f: F) -> Result<usize, error::H3Error> {
    marbhttp_header_secure::binary_http::write_atomic(out, f)
}

/// RFC 9114 §8 HTTP/3, RFC 9204 §8 QPACK, and RFC 9000 §20 QUIC error codes and crate error type.
pub mod error {
    use core::fmt;
    use marbhttp_header_secure::{SecureError, SinkOverflow};

    macro_rules! define_wire_codes {
        ($(#[$meta:meta])* pub enum $ty:ident { $($var:ident = $code:literal => $name:literal, $doc:literal;)* } $(extra: $(#[$em:meta])* $ev:ident($et:ty), $efp:pat => $efe:expr, $etp:pat => $ete:expr, $edp:pat => $ede:expr;)?) => {
            $(#[$meta])* #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
            pub enum $ty { $(#[doc = $doc] $var,)* $($(#[$em])* $ev($et),)? /// Unrecognized wire error code.
                Unknown(u64) }
            impl $ty {
                /// Converts a raw wire `u64` error code into this enum.
                #[inline] pub const fn from_u64(code: u64) -> Self { match code { $($code => Self::$var,)* $($efp => $efe,)? other => Self::Unknown(other) } }
                /// Converts this error code into its wire-level `u64` value.
                #[inline] pub const fn as_u64(self) -> u64 { match self { $(Self::$var => $code,)* $($etp => $ete,)? Self::Unknown(v) => v } }
            }
            impl fmt::Display for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { match *self { $(Self::$var => f.write_str($name),)* $($edp => ($ede)(f),)? Self::Unknown(v) => write!(f, "UNKNOWN({v:#x})") } }
            }
        };
    }

    define_wire_codes! {
        /// RFC 9114 §8.1 HTTP/3 and RFC 9204 §8.3 QPACK application error codes.
        pub enum H3ErrorCode {
            NoError = 0x0100 => "H3_NO_ERROR", "`0x0100`: No error."; GeneralProtocolError = 0x0101 => "H3_GENERAL_PROTOCOL_ERROR", "`0x0101`: General protocol error."; InternalError = 0x0102 => "H3_INTERNAL_ERROR", "`0x0102`: Internal error.";
            StreamCreationError = 0x0103 => "H3_STREAM_CREATION_ERROR", "`0x0103`: Stream creation error."; ClosedCriticalStream = 0x0104 => "H3_CLOSED_CRITICAL_STREAM", "`0x0104`: Critical stream closed.";
            FrameUnexpected = 0x0105 => "H3_FRAME_UNEXPECTED", "`0x0105`: Unexpected frame or reserved H2 frame."; FrameError = 0x0106 => "H3_FRAME_ERROR", "`0x0106`: Malformed frame.";
            ExcessiveLoad = 0x0107 => "H3_EXCESSIVE_LOAD", "`0x0107`: Excessive load."; IdError = 0x0108 => "H3_ID_ERROR", "`0x0108`: Invalid stream or push ID."; SettingsError = 0x0109 => "H3_SETTINGS_ERROR", "`0x0109`: Invalid SETTINGS.";
            MissingSettings = 0x010a => "H3_MISSING_SETTINGS", "`0x010a`: Missing initial SETTINGS."; RequestRejected = 0x010b => "H3_REQUEST_REJECTED", "`0x010b`: Request rejected."; RequestCancelled = 0x010c => "H3_REQUEST_CANCELLED", "`0x010c`: Request cancelled.";
            RequestIncomplete = 0x010d => "H3_REQUEST_INCOMPLETE", "`0x010d`: Incomplete request."; MessageError = 0x010e => "H3_MESSAGE_ERROR", "`0x010e`: Malformed HTTP message."; ConnectError = 0x010f => "H3_CONNECT_ERROR", "`0x010f`: CONNECT tunnel error.";
            VersionFallback = 0x0110 => "H3_VERSION_FALLBACK", "`0x0110`: Retry over HTTP/1.1."; QpackDecompressionFailed = 0x0200 => "QPACK_DECOMPRESSION_FAILED", "`0x0200`: QPACK decompression failed.";
            QpackEncoderStreamError = 0x0201 => "QPACK_ENCODER_STREAM_ERROR", "`0x0201`: QPACK encoder stream error."; QpackDecoderStreamError = 0x0202 => "QPACK_DECODER_STREAM_ERROR", "`0x0202`: QPACK decoder stream error.";
        }
    }

    define_wire_codes! {
        /// RFC 9000 §20.1 QUIC transport error codes.
        pub enum QuicTransportErrorCode {
            NoError = 0x00 => "NO_ERROR", "`0x00`: No error."; InternalError = 0x01 => "INTERNAL_ERROR", "`0x01`: Internal error."; ConnectionRefused = 0x02 => "CONNECTION_REFUSED", "`0x02`: Connection refused.";
            FlowControlError = 0x03 => "FLOW_CONTROL_ERROR", "`0x03`: Flow control error."; StreamLimitError = 0x04 => "STREAM_LIMIT_ERROR", "`0x04`: Stream limit error."; StreamStateError = 0x05 => "STREAM_STATE_ERROR", "`0x05`: Invalid stream state.";
            FinalSizeError = 0x06 => "FINAL_SIZE_ERROR", "`0x06`: Final size error."; FrameEncodingError = 0x07 => "FRAME_ENCODING_ERROR", "`0x07`: Malformed QUIC frame."; TransportParameterError = 0x08 => "TRANSPORT_PARAMETER_ERROR", "`0x08`: Invalid transport parameter.";
            ConnectionIdLimitError = 0x09 => "CONNECTION_ID_LIMIT_ERROR", "`0x09`: Connection ID limit exceeded."; ProtocolViolation = 0x0a => "PROTOCOL_VIOLATION", "`0x0a`: Protocol violation."; InvalidToken = 0x0b => "INVALID_TOKEN", "`0x0b`: Invalid token.";
            ApplicationError = 0x0c => "APPLICATION_ERROR", "`0x0c`: Application error."; CryptoBufferExceeded = 0x0d => "CRYPTO_BUFFER_EXCEEDED", "`0x0d`: CRYPTO buffer exceeded."; KeyUpdateError = 0x0e => "KEY_UPDATE_ERROR", "`0x0e`: Key update failed.";
            AeadLimitReached = 0x0f => "AEAD_LIMIT_REACHED", "`0x0f`: AEAD limit reached."; NoViablePath = 0x10 => "NO_VIABLE_PATH", "`0x10`: No viable path.";
        }
        extra: /// `0x0100..=0x01ff`: TLS alert carried as a QUIC CRYPTO_ERROR.
            CryptoError(u8), c @ 0x0100..=0x01ff => Self::CryptoError((c & 0xff) as u8), Self::CryptoError(alert) => 0x0100 | (alert as u64), Self::CryptoError(alert) => |f: &mut fmt::Formatter<'_>| write!(f, "CRYPTO_ERROR({alert:#x})");
    }

    doc_enum! {
        /// RFC 9114 / RFC 9204 error scope indicating whether an [`H3Error`] terminates the connection or only a single stream.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum H3ErrorScope {
            "Connection-level error: endpoint must close the QUIC connection (`CONNECTION_CLOSE`)." => Connection;
            "Stream-level error: only the affected stream is reset (`RESET_STREAM` / `STOP_SENDING`)." => Stream;
            "Local or transient operational error (e.g. `Incomplete` input or caller `BufferTooSmall`)." => Local;
        }
    }

    macro_rules! define_h3_errors {
        ($($var:ident => ($code:ident, $scope:ident, $msg:literal);)*) => {
            /// Unified error type returned by `marbhttp-h3` QUIC, QPACK, framing, validation, and connection APIs.
            #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub enum H3Error { $(#[doc = $msg] $var,)* /// Security violation reported by `marbhttp-header-secure`.
                HeaderSecurity(SecureError) }
            impl H3Error {
                /// Maps this error to the corresponding RFC 9114 / RFC 9204 [`H3ErrorCode`].
                #[inline] pub const fn h3_error_code(self) -> H3ErrorCode { match self { $(Self::$var => H3ErrorCode::$code,)* Self::HeaderSecurity(_) => H3ErrorCode::MessageError } }
                /// Returns the RFC 9114 / RFC 9204 [`H3ErrorScope`] (`Connection`, `Stream`, or `Local`) for this error.
                #[inline] pub const fn scope(self) -> H3ErrorScope { match self { $(Self::$var => H3ErrorScope::$scope,)* Self::HeaderSecurity(_) => H3ErrorScope::Stream } }
                /// Returns `true` if this error requires closing the entire HTTP/3 connection.
                #[inline] pub const fn is_connection_error(self) -> bool { matches!(self.scope(), H3ErrorScope::Connection) }
                /// Returns `true` if this error is scoped to a single HTTP/3 stream.
                #[inline] pub const fn is_stream_error(self) -> bool { matches!(self.scope(), H3ErrorScope::Stream) }
            }
            impl fmt::Display for H3Error {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { match self { $(Self::$var => f.write_str($msg),)* Self::HeaderSecurity(e) => write!(f, "HTTP/3 header security error: {e}") } }
            }
            impl core::error::Error for H3Error {
                fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { match self { Self::HeaderSecurity(e) => Some(e), _ => None } }
            }
        };
    }

    define_h3_errors! {
        Incomplete => (GeneralProtocolError, Local, "incomplete input"); BufferTooSmall => (GeneralProtocolError, Local, "output buffer too small");
        VarIntOverflow => (FrameError, Connection, "QUIC variable-length integer overflow"); NonMinimalVarInt => (FrameError, Connection, "non-minimal QUIC variable-length integer encoding");
        InvalidQuicPacket => (GeneralProtocolError, Connection, "malformed QUIC packet header"); InitialDatagramTooSmall => (GeneralProtocolError, Connection, "client Initial datagram smaller than 1200 bytes");
        AntiAmplificationLimit => (GeneralProtocolError, Connection, "QUIC 3x anti-amplification budget exceeded"); InvalidAlpn => (GeneralProtocolError, Connection, "TLS ALPN did not negotiate h3");
        InvalidEncryptionState => (GeneralProtocolError, Connection, "invalid QUIC encryption-level state transition"); ZeroRttReplayRejected => (RequestRejected, Stream, "unsafe HTTP method rejected on 0-RTT early data");
        RequestRejected => (RequestRejected, Stream, "HTTP/3 request rejected"); InvalidConnectionClose => (GeneralProtocolError, Connection, "malformed QUIC CONNECTION_CLOSE frame");
        FrameUnexpected => (FrameUnexpected, Connection, "unexpected HTTP/3 frame or reserved HTTP/2 frame type"); FrameError => (FrameError, Connection, "malformed HTTP/3 frame");
        FrameTooLarge => (ExcessiveLoad, Connection, "HTTP/3 frame payload exceeds configured limit"); DuplicateCriticalStream => (StreamCreationError, Connection, "duplicate critical HTTP/3 unidirectional stream");
        StreamCreationError => (StreamCreationError, Connection, "disallowed HTTP/3 unidirectional stream type for peer role"); ClosedCriticalStream => (ClosedCriticalStream, Connection, "critical HTTP/3 unidirectional stream closed");
        MissingSettings => (MissingSettings, Connection, "control stream missing initial SETTINGS frame"); SettingsError => (SettingsError, Connection, "invalid HTTP/3 SETTINGS parameter");
        IdError => (IdError, Connection, "invalid HTTP/3 stream or push ID"); MaxConcurrentStreamsExceeded => (ExcessiveLoad, Connection, "maximum concurrent HTTP/3 streams exceeded");
        QpackIntegerOverflow => (QpackDecompressionFailed, Connection, "QPACK integer overflow"); InvalidHuffman => (QpackDecompressionFailed, Connection, "invalid QPACK Huffman encoding");
        QpackDecompressionFailed => (QpackDecompressionFailed, Connection, "QPACK decompression failed"); QpackEncoderStreamError => (QpackEncoderStreamError, Connection, "QPACK encoder stream error");
        QpackDecoderStreamError => (QpackDecoderStreamError, Connection, "QPACK decoder stream error"); QpackTableCapacityExceeded => (QpackEncoderStreamError, Connection, "QPACK dynamic table capacity exceeded");
        QpackBlockedStreamLimit => (QpackDecompressionFailed, Connection, "QPACK blocked stream limit exceeded"); FieldSectionTooLarge => (ExcessiveLoad, Stream, "decoded field section exceeds max size");
        InvalidPseudoHeader => (MessageError, Stream, "invalid HTTP/3 pseudo-header"); InvalidHeaderName => (MessageError, Stream, "invalid HTTP/3 header name");
        InvalidHeaderValue => (MessageError, Stream, "invalid HTTP/3 header value"); ForbiddenHeader => (MessageError, Stream, "forbidden HTTP/1.1 connection-specific header");
        ContentLengthMismatch => (MessageError, Stream, "HTTP/3 DATA length does not match content-length"); BodyTooLarge => (MessageError, Stream, "HTTP/3 request body exceeds configured maximum size");
        ConnectionClosed => (GeneralProtocolError, Connection, "QUIC connection is closed");
    }

    compact_items! {
        impl From<SecureError> for H3Error { #[inline] fn from(err: SecureError) -> Self { Self::HeaderSecurity(err) } }
        impl From<SinkOverflow> for H3Error { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
    }
}

/// RFC 9000 §16 QUIC variable-length integer (`u64` up to `2^62 - 1`) codec.
pub mod varint {
    use marbhttp_header_secure::ByteSink;

    use crate::error::H3Error;

    pub_consts! {
        "Maximum representable QUIC variable-length integer (`2^62 - 1`)." => MAX_VARINT: u64 = (1u64 << 62) - 1;
        "Maximum value representable in a 1-byte QUIC VarInt (`2^6 - 1 = 63`)." => MAX_VARINT_1B: u64 = 63;
        "Maximum value representable in a 2-byte QUIC VarInt (`2^14 - 1 = 16_383`)." => MAX_VARINT_2B: u64 = 16_383;
        "Maximum value representable in a 4-byte QUIC VarInt (`2^30 - 1 = 1_073_741_823`)." => MAX_VARINT_4B: u64 = 1_073_741_823;
        "Largest valid client-initiated bidirectional QUIC stream ID (`2^62 - 4`) for RFC 9114 §5.2 Phase-1 `GOAWAY`." => MAX_CLIENT_BIDI_STREAM_ID: u64 = (1u64 << 62) - 4;
    }

    compact_items! {
        /// Returns the encoded byte length (`1`, `2`, `4`, or `8`) for `v`, or `None` if `v > MAX_VARINT`.
        #[inline] pub const fn varint_len(v: u64) -> Option<usize> {
            if v <= MAX_VARINT_1B { Some(1) } else if v <= MAX_VARINT_2B { Some(2) } else if v <= MAX_VARINT_4B { Some(4) } else if v <= MAX_VARINT { Some(8) } else { None }
        }
        /// Decodes an RFC 9000 §16 QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`.
        #[inline(always)] pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), H3Error> {
            if let Some(&chunk) = buf.first_chunk::<8>() { let len = 1usize << (chunk[0] >> 6); return Ok(((u64::from_be_bytes(chunk) & 0x3fff_ffff_ffff_ffff) >> (64 - (len << 3)), len)); }
            let &first = buf.first().ok_or(H3Error::Incomplete)?;
            match first >> 6 {
                0 => Ok((first as u64, 1)), 1 => buf.first_chunk::<2>().ok_or(H3Error::Incomplete).map(|&c| ((u16::from_be_bytes(c) & 0x3fff) as u64, 2)),
                2 => buf.first_chunk::<4>().ok_or(H3Error::Incomplete).map(|&c| ((u32::from_be_bytes(c) & 0x3fff_ffff) as u64, 4)), _ => Err(H3Error::Incomplete),
            }
        }
        /// Decodes a QUIC variable-length integer and verifies that it used the minimal-length encoding.
        #[inline] pub fn decode_varint_minimal(buf: &[u8]) -> Result<(u64, usize), H3Error> { let (val, len) = decode_varint(buf)?; bail_if!(len != varint_len(val).ok_or(H3Error::VarIntOverflow)?, H3Error::NonMinimalVarInt); Ok((val, len)) }
        /// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer into `out`, returning bytes written.
        #[inline(always)] pub fn encode_varint(v: u64, out: &mut [u8]) -> Result<usize, H3Error> {
            if v <= MAX_VARINT_1B { *out.first_mut().ok_or(H3Error::BufferTooSmall)? = v as u8; Ok(1) }
            else if v <= MAX_VARINT_2B { *out.first_chunk_mut::<2>().ok_or(H3Error::BufferTooSmall)? = ((v as u16) | 0x4000).to_be_bytes(); Ok(2) }
            else if v <= MAX_VARINT_4B { *out.first_chunk_mut::<4>().ok_or(H3Error::BufferTooSmall)? = ((v as u32) | 0x8000_0000).to_be_bytes(); Ok(4) }
            else if v <= MAX_VARINT { *out.first_chunk_mut::<8>().ok_or(H3Error::BufferTooSmall)? = (v | 0xc000_0000_0000_0000).to_be_bytes(); Ok(8) }
            else { Err(H3Error::VarIntOverflow) }
        }
        /// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer and appends it to any [`ByteSink`].
        #[inline(always)] pub fn encode_varint_vec<S: ByteSink + ?Sized>(v: u64, out: &mut S) -> Result<usize, H3Error> {
            if v <= MAX_VARINT_1B { out.try_push(v as u8)?; return Ok(1); }
            let mut tmp = [0u8; 8]; let n = encode_varint(v, &mut tmp)?; out.try_extend_from_slice(&tmp[..n])?; Ok(n)
        }
    }
}

/// RFC 9114 §7 HTTP/3 frame codecs, `SETTINGS` iterator, RFC 9218 [`H3Priority`], and unidirectional stream types.
pub mod frame {
    use marbhttp_header_secure::ByteSink;

    use crate::error::H3Error;
    use crate::varint::{decode_varint, encode_varint, encode_varint_vec, varint_len, MAX_VARINT};

    macro_rules! define_varint_enum {
        ($(#[$meta:meta])* pub enum $ty:ident { $($var:ident = $code:literal, $doc:literal;)* } $(reject $rej:pat => $err:expr;)?) => {
            $(#[$meta])* #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
            pub enum $ty { $(#[doc = $doc] $var,)* /// Unknown or GREASE extension identifier.
                Unknown(u64) }
            impl $ty {
                /// Converts this identifier into its wire VarInt value.
                #[inline] pub const fn as_u64(self) -> u64 { match self { $(Self::$var => $code,)* Self::Unknown(v) => v } }
                define_varint_enum!(@from $(reject $rej => $err;)? $($var = $code;)*);
            }
        };
        (@from reject $rej:pat => $err:expr; $($var:ident = $code:literal;)*) => {
            /// Converts a raw VarInt identifier into this enum, rejecting reserved HTTP/2 values.
            #[inline] pub const fn from_u64(raw: u64) -> Result<Self, H3Error> { match raw { $($code => Ok(Self::$var),)* $rej => Err($err), other => Ok(Self::Unknown(other)) } }
        };
        (@from $($var:ident = $code:literal;)*) => {
            /// Converts a raw VarInt identifier into this enum.
            #[inline] pub const fn from_u64(raw: u64) -> Self { match raw { $($code => Self::$var,)* other => Self::Unknown(other) } }
        };
    }

    define_varint_enum! {
        /// RFC 9114 §7.2 HTTP/3 frame types.
        pub enum H3FrameType {
            Data = 0x00, "`0x00`: Request/response payload bytes."; Headers = 0x01, "`0x01`: QPACK-encoded HTTP header or trailer field section.";
            CancelPush = 0x03, "`0x03`: Cancels a server push (`push_id`)."; Settings = 0x04, "`0x04`: Connection-level configuration parameters.";
            PushPromise = 0x05, "`0x05`: Initiates a server push (`push_id` + field section)."; GoAway = 0x07, "`0x07`: Graceful connection shutdown.";
            MaxPushId = 0x0d, "`0x0d`: Upper bound on server push IDs.";
            PriorityUpdateRequest = 0x0f0700, "`0x0f0700`: RFC 9218 `PRIORITY_UPDATE` for a request stream.";
            PriorityUpdatePush = 0x0f0701, "`0x0f0701`: RFC 9218 `PRIORITY_UPDATE` for a push stream.";
        }
        reject 0x02 | 0x06 | 0x08 | 0x09 => H3Error::FrameUnexpected;
    }

    define_varint_enum! {
        /// RFC 9114 §7.2.4.1 / RFC 9204 §5 / RFC 9220 §3 HTTP/3 `SETTINGS` parameter identifiers.
        pub enum H3SettingId {
            QpackMaxTableCapacity = 0x01, "`0x01`: `SETTINGS_QPACK_MAX_TABLE_CAPACITY`."; MaxFieldSectionSize = 0x06, "`0x06`: `SETTINGS_MAX_FIELD_SECTION_SIZE`.";
            QpackBlockedStreams = 0x07, "`0x07`: `SETTINGS_QPACK_BLOCKED_STREAMS`."; EnableConnectProtocol = 0x08, "`0x08`: `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220).";
            H3Datagram = 0x33, "`0x33`: `SETTINGS_H3_DATAGRAM` (RFC 9297).";
        }
        reject 0x02..=0x05 => H3Error::SettingsError;
    }

    define_varint_enum! {
        /// RFC 9114 §6.2 / RFC 9204 §4.2 HTTP/3 unidirectional stream types.
        pub enum UniStreamType { Control = 0x00, "`0x00`: Control stream."; Push = 0x01, "`0x01`: Push stream."; QpackEncoder = 0x02, "`0x02`: QPACK encoder stream."; QpackDecoder = 0x03, "`0x03`: QPACK decoder stream."; }
    }

    doc_struct! {
        /// Decoded RFC 9114 §7.1 HTTP/3 frame header (`Type` + `Length`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H3FrameHeader { "Frame type." => pub frame_type: H3FrameType, "Payload length in bytes." => pub length: u64 }
    }
    doc_struct! {
        /// A single HTTP/3 `SETTINGS` identifier/value pair.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H3Setting { "Setting identifier." => pub id: H3SettingId, "Setting value." => pub value: u64 }
    }
    doc_struct! {
        /// RFC 9218 §4 HTTP Extensible Priority parameters (`u` urgency `0..=7`, `i` incremental delivery).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct H3Priority { "Urgency level (`0` = highest, `7` = lowest, default `3`)." => pub urgency: u8, "Whether response bytes can be processed incrementally (default `false`)." => pub incremental: bool }
    }
    impl_default!(H3Priority => Self::DEFAULT;);

    doc_enum! {
        /// Typed RFC 9114 §7.2 HTTP/3 frame borrowing payload slices directly from input wire bytes.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum H3Frame<'a> {
            "`DATA` (`0x00`) frame." => Data { "Application payload bytes." => payload: &'a [u8] };
            "`HEADERS` (`0x01`) frame carrying a QPACK-encoded field section." => Headers { "Encoded QPACK field section bytes." => encoded_field_section: &'a [u8] };
            "`CANCEL_PUSH` (`0x03`) frame." => CancelPush { "Push ID being cancelled." => push_id: u64 };
            "`SETTINGS` (`0x04`) frame." => Settings { "Raw VarInt key-value pairs (iterate with [`H3SettingsIter`])." => payload: &'a [u8] };
            "`PUSH_PROMISE` (`0x05`) frame." => PushPromise { "Promised push ID." => push_id: u64, "Encoded QPACK field section bytes." => encoded_field_section: &'a [u8] };
            "`GOAWAY` (`0x07`) frame." => GoAway { "Highest stream ID (from server) or push ID (from client)." => id: u64 };
            "`MAX_PUSH_ID` (`0x0d`) frame." => MaxPushId { "Maximum allowed push ID." => push_id: u64 };
            "RFC 9218 `PRIORITY_UPDATE` (`0x0f0700`) frame for a request stream." => PriorityUpdateRequest { "Prioritized request stream ID." => element_id: u64, "Structured Fields Priority value." => priority_field_value: &'a [u8] };
            "RFC 9218 `PRIORITY_UPDATE` (`0x0f0701`) frame for a push stream." => PriorityUpdatePush { "Prioritized push ID." => element_id: u64, "Structured Fields Priority value." => priority_field_value: &'a [u8] };
            "Unknown / GREASE extension frame to be ignored per RFC 9114 §7.2.8." => Unknown { "Raw frame type identifier." => frame_type: u64, "Raw payload bytes." => payload: &'a [u8] };
        }
    }

    compact_items! {
        /// Zero-allocation iterator over `SETTINGS` pairs in a `SETTINGS` frame payload.
        #[derive(Clone, Copy, Debug)] pub struct H3SettingsIter<'a> { buf: &'a [u8] }
        impl H3FrameType {
            /// Returns `true` if `raw` is a reserved HTTP/2 frame type forbidden in HTTP/3.
            #[inline] pub const fn is_reserved_h2(raw: u64) -> bool { matches!(raw, 0x02 | 0x06 | 0x08 | 0x09) }
            /// Returns `true` if `raw` matches the RFC 9114 §7.2.8 GREASE formula `0x1f * N + 0x21`.
            #[inline] pub const fn is_grease(raw: u64) -> bool { raw >= 0x21 && (raw - 0x21).is_multiple_of(0x1f) }
        }
        impl H3FrameHeader {
            /// Decodes an HTTP/3 frame header from `buf`, returning `(H3FrameHeader, bytes_consumed)`.
            #[inline(always)] pub fn decode(buf: &[u8]) -> Result<(Self, usize), H3Error> {
                let &first = buf.first().ok_or(H3Error::Incomplete)?;
                let (frame_type, n1) = if first < 64 { (H3FrameType::from_u64(first as u64)?, 1) } else { let (raw, n) = decode_varint(buf)?; (H3FrameType::from_u64(raw)?, n) };
                let (length, n2) = decode_varint(&buf[n1..])?; Ok((Self { frame_type, length }, n1 + n2))
            }
            /// Encodes this frame header into `out`, returning the number of bytes written.
            #[inline(always)] pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, H3Error> {
                let mut tmp = [0u8; 16]; let n1 = encode_varint(self.frame_type.as_u64(), &mut tmp)?; let n2 = encode_varint(self.length, &mut tmp[n1..])?;
                out.try_extend_from_slice(&tmp[..n1 + n2])?; Ok(n1 + n2)
            }
        }
        impl<'a> H3SettingsIter<'a> {
            /// Creates a new [`H3SettingsIter`] over `payload`.
            #[inline] pub const fn new(payload: &'a [u8]) -> Self { Self { buf: payload } }
            #[inline] fn parse_next(&mut self) -> Result<H3Setting, H3Error> {
                let (raw_id, n1) = decode_varint(self.buf).map_err(|_| H3Error::FrameError)?; let id = H3SettingId::from_u64(raw_id)?;
                let (value, n2) = decode_varint(&self.buf[n1..]).map_err(|_| H3Error::FrameError)?;
                bail_if!(matches!(id, H3SettingId::EnableConnectProtocol | H3SettingId::H3Datagram) && value > 1, H3Error::SettingsError);
                self.buf = &self.buf[n1 + n2..]; Ok(H3Setting { id, value })
            }
        }
        impl Iterator for H3SettingsIter<'_> {
            type Item = Result<H3Setting, H3Error>;
            #[inline] fn next(&mut self) -> Option<Self::Item> { (!self.buf.is_empty()).then(|| self.parse_next().inspect_err(|_| self.buf = &[])) }
        }
        /// Encodes a slice of [`H3Setting`] entries into a complete `SETTINGS` HTTP/3 frame in `out` with zero temporary allocations.
        pub fn encode_h3_settings<S: ByteSink + ?Sized>(settings: &[H3Setting], out: &mut S) -> Result<usize, H3Error> {
            let mut payload_len = 0u64;
            for s in settings {
                bail_if!(matches!(s.id, H3SettingId::Unknown(0x02..=0x05)) || (matches!(s.id, H3SettingId::EnableConnectProtocol | H3SettingId::H3Datagram) && s.value > 1), H3Error::SettingsError);
                let n = varint_len(s.id.as_u64()).ok_or(H3Error::VarIntOverflow)? as u64 + varint_len(s.value).ok_or(H3Error::VarIntOverflow)? as u64;
                payload_len = payload_len.checked_add(n).ok_or(H3Error::FrameTooLarge)?;
            }
            crate::write_atomic(out, |out| { H3FrameHeader { frame_type: H3FrameType::Settings, length: payload_len }.encode(out)?; for s in settings { encode_varint_vec(s.id.as_u64(), out)?; encode_varint_vec(s.value, out)?; } Ok(()) })
        }
        #[inline] fn decode_single_varint(payload: &[u8]) -> Result<u64, H3Error> { decode_varint(payload).ok().filter(|&(_, n)| n == payload.len()).map(|(v, _)| v).ok_or(H3Error::FrameError) }
        #[inline(always)] fn slice_frame_payload(buf: &[u8], hdr_len: usize, length: u64, max_payload_len: usize) -> Result<(&[u8], usize), H3Error> {
            let payload_len = usize::try_from(length).map_err(|_| H3Error::FrameTooLarge)?; bail_if!(payload_len > max_payload_len, H3Error::FrameTooLarge);
            let total = hdr_len.checked_add(payload_len).ok_or(H3Error::FrameTooLarge)?; bail_if!(buf.len() < total, H3Error::Incomplete);
            Ok((&buf[hdr_len..total], total))
        }
        #[cold] #[inline(never)] fn parse_h3_frame_other(buf: &[u8], max_payload_len: usize) -> Result<(H3Frame<'_>, usize), H3Error> {
            let (raw, n1) = decode_varint(buf)?; bail_if!(H3FrameType::is_reserved_h2(raw), H3Error::FrameUnexpected);
            let (length, n2) = decode_varint(&buf[n1..])?; let (payload, total) = slice_frame_payload(buf, n1 + n2, length, max_payload_len)?;
            let frame = match raw {
                0x00 => H3Frame::Data { payload }, 0x01 => H3Frame::Headers { encoded_field_section: payload }, 0x03 => H3Frame::CancelPush { push_id: decode_single_varint(payload)? }, 0x04 => H3Frame::Settings { payload },
                0x05 => { let (push_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?; H3Frame::PushPromise { push_id, encoded_field_section: &payload[n..] } }
                0x07 => H3Frame::GoAway { id: decode_single_varint(payload)? }, 0x0d => H3Frame::MaxPushId { push_id: decode_single_varint(payload)? },
                0x0f0700 | 0x0f0701 => { let (element_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?; if raw == 0x0f0700 { H3Frame::PriorityUpdateRequest { element_id, priority_field_value: &payload[n..] } } else { H3Frame::PriorityUpdatePush { element_id, priority_field_value: &payload[n..] } } }
                frame_type => H3Frame::Unknown { frame_type, payload },
            };
            Ok((frame, total))
        }
        #[cold] #[inline(never)] fn parse_h3_request_frame_slow(buf: &[u8], max_payload_len: usize) -> Result<(H3Frame<'_>, usize), H3Error> {
            let (raw, n1) = decode_varint(buf)?; let (length, n2) = decode_varint(&buf[n1..])?;
            bail_if!(matches!(raw, 0x02..=0x09 | 0x0d | 0x0f0700 | 0x0f0701), H3Error::FrameUnexpected);
            let (payload, total) = slice_frame_payload(buf, n1 + n2, length, max_payload_len)?;
            Ok((match raw { 0x00 => H3Frame::Data { payload }, 0x01 => H3Frame::Headers { encoded_field_section: payload }, frame_type => H3Frame::Unknown { frame_type, payload } }, total))
        }
        #[inline(always)] fn parse_h3_frame_fast<const REQ_ONLY: bool>(buf: &[u8], max_payload_len: usize) -> Result<(H3Frame<'_>, usize), H3Error> {
            if let Some(&c) = buf.first_chunk::<10>() {
                let (raw, n1, len_raw) = if c[0] < 64 {
                    if c[0] > 1 && c[0] <= 0x0d { return if REQ_ONLY { parse_h3_request_frame_slow(buf, max_payload_len) } else { parse_h3_frame_other(buf, max_payload_len) }; }
                    (c[0] as u64, 1usize, u64::from_be_bytes([c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8]]))
                } else if c[0] < 0x80 {
                    let v = (u16::from_be_bytes([c[0], c[1]]) & 0x3fff) as u64;
                    if v <= 0x0d { return if REQ_ONLY { parse_h3_request_frame_slow(buf, max_payload_len) } else { parse_h3_frame_other(buf, max_payload_len) }; }
                    (v, 2usize, u64::from_be_bytes([c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9]]))
                } else { return if REQ_ONLY { parse_h3_request_frame_slow(buf, max_payload_len) } else { parse_h3_frame_other(buf, max_payload_len) }; };
                let n2 = 1usize << (len_raw >> 62);
                let payload_len = ((len_raw & 0x3fff_ffff_ffff_ffff) >> (64 - (n2 << 3))) as usize;
                let hdr_len = n1 + n2;
                if payload_len > max_payload_len.min(buf.len() - hdr_len) { return Err(if payload_len > max_payload_len { H3Error::FrameTooLarge } else { H3Error::Incomplete }); }
                let (total, payload) = (hdr_len + payload_len, &buf[hdr_len..hdr_len + payload_len]);
                return Ok((match raw { 0 => H3Frame::Data { payload }, 1 => H3Frame::Headers { encoded_field_section: payload }, _ => H3Frame::Unknown { frame_type: raw, payload } }, total));
            }
            if REQ_ONLY { parse_h3_request_frame_slow(buf, max_payload_len) } else { parse_h3_frame_other(buf, max_payload_len) }
        }
        #[inline(always)] pub(crate) fn parse_h3_request_frame(buf: &[u8], max_payload_len: usize) -> Result<(H3Frame<'_>, usize), H3Error> { parse_h3_frame_fast::<true>(buf, max_payload_len) }
        /// Parses a single HTTP/3 frame from `buf`, enforcing `max_payload_len` and rejecting reserved H2 frame types.
        #[inline(always)] pub fn parse_h3_frame(buf: &[u8], max_payload_len: usize) -> Result<(H3Frame<'_>, usize), H3Error> { parse_h3_frame_fast::<false>(buf, max_payload_len) }
        #[inline] fn encode_raw_frame<S: ByteSink + ?Sized>(frame_type: H3FrameType, payload: &[u8], out: &mut S) -> Result<(), H3Error> { H3FrameHeader { frame_type, length: payload.len() as u64 }.encode(out)?; out.try_extend_from_slice(payload)?; Ok(()) }
        #[inline] fn encode_varint_prefixed_frame<S: ByteSink + ?Sized>(frame_type: H3FrameType, id: u64, tail: &[u8], out: &mut S) -> Result<(), H3Error> {
            let mut tmp = [0u8; 8]; let n = encode_varint(id, &mut tmp)?;
            H3FrameHeader { frame_type, length: (n as u64).checked_add(tail.len() as u64).ok_or(H3Error::FrameTooLarge)? }.encode(out)?;
            out.try_extend_from_slice(&tmp[..n])?; if !tail.is_empty() { out.try_extend_from_slice(tail)?; } Ok(())
        }
        /// Encodes a typed [`H3Frame`] into `out`, returning the number of bytes written.
        pub fn encode_h3_frame<S: ByteSink + ?Sized>(frame: &H3Frame<'_>, out: &mut S) -> Result<usize, H3Error> {
            crate::write_atomic(out, |out| match *frame {
                H3Frame::Data { payload } => encode_raw_frame(H3FrameType::Data, payload, out), H3Frame::Headers { encoded_field_section } => encode_raw_frame(H3FrameType::Headers, encoded_field_section, out),
                H3Frame::Settings { payload } => encode_raw_frame(H3FrameType::Settings, payload, out), H3Frame::CancelPush { push_id } => encode_varint_prefixed_frame(H3FrameType::CancelPush, push_id, &[], out),
                H3Frame::GoAway { id } => encode_varint_prefixed_frame(H3FrameType::GoAway, id, &[], out), H3Frame::MaxPushId { push_id } => encode_varint_prefixed_frame(H3FrameType::MaxPushId, push_id, &[], out),
                H3Frame::PushPromise { push_id, encoded_field_section } => encode_varint_prefixed_frame(H3FrameType::PushPromise, push_id, encoded_field_section, out),
                H3Frame::PriorityUpdateRequest { element_id, priority_field_value } => encode_varint_prefixed_frame(H3FrameType::PriorityUpdateRequest, element_id, priority_field_value, out),
                H3Frame::PriorityUpdatePush { element_id, priority_field_value } => encode_varint_prefixed_frame(H3FrameType::PriorityUpdatePush, element_id, priority_field_value, out),
                H3Frame::Unknown { frame_type, payload } => { bail_if!(H3FrameType::is_reserved_h2(frame_type), H3Error::FrameUnexpected); encode_raw_frame(H3FrameType::Unknown(frame_type), payload, out) }
            })
        }
        impl From<marbhttp_header_secure::binary_http::ExtensiblePriority> for H3Priority { #[inline(always)] fn from(p: marbhttp_header_secure::binary_http::ExtensiblePriority) -> Self { Self { urgency: p.urgency, incremental: p.incremental } } }
        impl From<H3Priority> for marbhttp_header_secure::binary_http::ExtensiblePriority { #[inline(always)] fn from(p: H3Priority) -> Self { Self::new(p.urgency, p.incremental) } }
        impl H3Priority {
            /// Default RFC 9218 priority (`urgency = 3`, `incremental = false`).
            pub const DEFAULT: Self = Self { urgency: 3, incremental: false };
            /// Creates a validated [`H3Priority`], clamping `urgency` to `0..=7`.
            #[inline] pub const fn new(urgency: u8, incremental: bool) -> Self { Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental } }
            /// Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload).
            #[inline] pub fn parse(input: &[u8]) -> Option<Self> { marbhttp_header_secure::binary_http::ExtensiblePriority::parse(input).map(Self::from) }
            /// Serializes this [`H3Priority`] into RFC 9218 Structured Fields Dictionary wire bytes in `out`.
            #[inline] pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, H3Error> { marbhttp_header_secure::binary_http::ExtensiblePriority::from(self).encode(out).map_err(H3Error::from) }
        }
        impl UniStreamType {
            /// Returns `true` if this stream type is critical (`Control`, `QpackEncoder`, `QpackDecoder`).
            #[inline] pub const fn is_critical(self) -> bool { matches!(self, Self::Control | Self::QpackEncoder | Self::QpackDecoder) }
            /// Decodes a unidirectional stream type VarInt from `buf`.
            #[inline] pub fn decode(buf: &[u8]) -> Result<(Self, usize), H3Error> { decode_varint(buf).map(|(raw, n)| (Self::from_u64(raw), n)) }
            /// Encodes this unidirectional stream type VarInt into `out`.
            #[inline] pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, H3Error> { encode_varint_vec(self.as_u64(), out) }
        }
        /// Decodes an RFC 9297 §2.1 HTTP/3 Datagram (`Quarter Stream ID` VarInt + payload), returning `(client_bidi_stream_id, payload)`.
        #[inline] pub fn decode_h3_datagram(buf: &[u8]) -> Result<(u64, &[u8]), H3Error> {
            let (quarter_id, n) = decode_varint(buf).map_err(|_| H3Error::FrameError)?;
            Ok((quarter_id.checked_mul(4).filter(|&s| s <= MAX_VARINT).ok_or(H3Error::IdError)?, &buf[n..]))
        }
        /// Encodes an RFC 9297 §2.1 HTTP/3 Datagram (`Quarter Stream ID` VarInt + `payload`) for a client-initiated bidirectional `stream_id` (`stream_id % 4 == 0`), returning bytes written.
        #[inline] pub fn encode_h3_datagram<S: ByteSink + ?Sized>(stream_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
            bail_if!((stream_id & 0x03) != 0 || stream_id > MAX_VARINT, H3Error::IdError);
            crate::write_atomic(out, |out| { encode_varint_vec(stream_id >> 2, out)?; out.try_extend_from_slice(payload)?; Ok(()) })
        }
    }
}

/// RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman encoder and 12-bit 2-symbol bit-buffer decoder.
pub mod huffman {
    use alloc::vec::Vec;
    use marbhttp_header_secure::huffman as shared;
    pub use marbhttp_header_secure::huffman::{huffman_encode, huffman_encode_into, huffman_encoded_len};

    use crate::error::H3Error;

    compact_items! {
        /// Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`.
        #[inline] pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H3Error> {
            shared::huffman_decode(input, out, max_out_len).map_err(|e| match e { shared::HuffmanError::InvalidCode => H3Error::InvalidHuffman, shared::HuffmanError::OutputTooLarge => H3Error::FieldSectionTooLarge })
        }
    }
}

/// RFC 9114 §4.2/§4.3 & RFC 9220 HTTP/3 header validation integrated with `marbhttp-header-secure`.
pub mod validate {
    pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};
    compact_items! {
        mod inner {
            marbhttp_header_secure::define_binary_http_validate!("HTTP/3", H3RequestHead, H3ResponseHead, crate::qpack::QpackScratch, crate::error::H3Error, true, false, validate_h3_request_slow, validate_h3_response, validate_h3_trailers, |sc: &crate::qpack::QpackScratch| sc.validation_provenance());
            pub(super) fn validate_with_priority_slow(sc: &crate::qpack::QpackScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<(H3RequestHead, Option<marbhttp_header_secure::Span>), crate::error::H3Error> {
                let h = marbhttp_header_secure::binary_http::validate_request::<true, false>(sc.headers(), sc.buffer(), sc.validation_provenance(), cfg).map_err(map_err)?;
                Ok((H3RequestHead::from(h), h.priority))
            }
        }
        pub use inner::{validate_h3_response, validate_h3_trailers, H3RequestHead, H3ResponseHead};
        /// Validates a decoded HTTP/3 request field section per RFC 9114 §4.3.1 & `marbhttp-header-secure`.
        #[inline] pub fn validate_h3_request(sc: &crate::qpack::QpackScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<H3RequestHead, crate::error::H3Error> { if let Some(h) = sc.try_fast_request(cfg) { return Ok(H3RequestHead::from(h)); } inner::validate_h3_request_slow(sc, cfg) }
        #[inline] pub(crate) fn validate_h3_request_with_priority(sc: &crate::qpack::QpackScratch, cfg: &marbhttp_header_secure::SecureConfig) -> Result<(H3RequestHead, Option<marbhttp_header_secure::Span>), crate::error::H3Error> { if let Some(h) = sc.try_fast_request(cfg) { return Ok((H3RequestHead::from(h), None)); } inner::validate_with_priority_slow(sc, cfg) }
    }
}

/// RFC 9000 / RFC 9001 QUIC packet header codecs, `StatelessReset`, `CONNECTION_CLOSE`,
/// and encryption-level lifecycle state machine.
pub mod quic {
    use marbhttp_header_secure::ByteSink;

    use crate::error::H3Error;
    use crate::varint::{decode_varint, encode_varint, encode_varint_vec};

    pub_consts! {
        "QUIC version 1 (RFC 9000)." => QUIC_VERSION_1: u32 = 0x0000_0001;
        "QUIC version 2 (RFC 9369)." => QUIC_VERSION_2: u32 = 0x6b33_43cf;
        "RFC 9000 §14.1 minimum UDP datagram size for a client `Initial` packet." => MIN_INITIAL_DATAGRAM_LEN: usize = 1200;
        "RFC 9000 §8.1 anti-amplification multiplier before client address validation." => ANTI_AMPLIFICATION_FACTOR: u64 = 3;
        "RFC 9001 §5.8 Retry Integrity Tag length in bytes." => RETRY_INTEGRITY_TAG_LEN: usize = 16;
        "RFC 9000 §10.3 Stateless Reset token length in bytes." => STATELESS_RESET_TOKEN_LEN: usize = 16;
        "Minimum length of a QUIC Stateless Reset datagram (5 bytes + 16-byte token)." => MIN_STATELESS_RESET_LEN: usize = 21;
        "Maximum Connection ID length in QUIC v1/v2 (RFC 9000 §17.2)." => MAX_CID_LEN: usize = 20;
        "HTTP/3 TLS ALPN token (RFC 9114 §3.1)." => ALPN_H3: &[u8] = b"h3";
        "RFC 9000 §19.19 `CONNECTION_CLOSE` transport frame type (`0x1c`)." => FRAME_CONNECTION_CLOSE_TRANSPORT: u64 = 0x1c;
        "RFC 9000 §19.19 `CONNECTION_CLOSE` application frame type (`0x1d`)." => FRAME_CONNECTION_CLOSE_APP: u64 = 0x1d;
    }

    doc_enum! {
        /// RFC 9001 §4.1.3 QUIC encryption levels.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum EncryptionLevel {
            "Initial keys derived from client DCID." => Initial;
            "0-RTT early-data keys (subject to replay protection)." => ZeroRtt;
            "TLS 1.3 Handshake keys." => Handshake;
            "1-RTT application data keys (post-handshake confirmation)." => OneRtt;
        }
    }

    doc_enum! {
        /// Replay-safety policy for HTTP/3 requests received at [`EncryptionLevel::ZeroRtt`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
        pub enum ZeroRttPolicy {
            "Reject non-idempotent / unsafe HTTP methods on `0-RTT`; allow safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`)." => #[default] RejectNonIdempotent;
            "Explicitly permit all HTTP methods on `0-RTT` (application handles replay protection)." => AllowAll;
            "Reject all `0-RTT` early-data requests." => Disabled;
        }
    }

    doc_enum! {
        /// Parsed QUIC Long Header or Short Header packet header (RFC 9000 §17).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum QuicPacketHeader<'a> {
            "Long Header `Initial` packet (RFC 9000 §17.2.2)." => Initial { "Negotiated QUIC version." => version: u32, "Destination CID (`0..=20`B)." => dcid: &'a [u8], "Source CID (`0..=20`B)." => scid: &'a [u8], "Address validation token." => token: &'a [u8], "Payload length." => payload_len: u64, "Packet number length (`1..=4`)." => pn_len: u8 };
            "Long Header `0-RTT` early-data packet (RFC 9000 §17.2.3)." => ZeroRtt { "Negotiated QUIC version." => version: u32, "Destination CID (`0..=20`B)." => dcid: &'a [u8], "Source CID (`0..=20`B)." => scid: &'a [u8], "Payload length." => payload_len: u64, "Packet number length (`1..=4`)." => pn_len: u8 };
            "Long Header `Handshake` packet (RFC 9000 §17.2.4)." => Handshake { "Negotiated QUIC version." => version: u32, "Destination CID (`0..=20`B)." => dcid: &'a [u8], "Source CID (`0..=20`B)." => scid: &'a [u8], "Payload length." => payload_len: u64, "Packet number length (`1..=4`)." => pn_len: u8 };
            "Long Header `Retry` packet (RFC 9000 §17.2.5)." => Retry { "Negotiated QUIC version." => version: u32, "Destination CID (`0..=20`B)." => dcid: &'a [u8], "Source CID (`0..=20`B)." => scid: &'a [u8], "Opaque Retry Token." => retry_token: &'a [u8], "16-byte Retry Integrity Tag." => integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN] };
            "Long Header `VersionNegotiation` packet (`version == 0`, RFC 9000 §17.2.1)." => VersionNegotiation { "Destination CID." => dcid: &'a [u8], "Source CID." => scid: &'a [u8], "Raw big-endian 4-byte supported version list." => versions: &'a [u8] };
            "Short Header `1-RTT` protected packet (RFC 9000 §17.3.1)." => ShortOneRtt { "Latency spin bit (`0x20`)." => spin_bit: bool, "Key phase bit (`0x04`)." => key_phase: bool, "Packet number length (`1..=4`)." => pn_len: u8, "Destination CID." => dcid: &'a [u8] };
        }
    }

    doc_enum! {
        /// RFC 9000 §19.19 `CONNECTION_CLOSE` frame (`0x1c` transport or `0x1d` application).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ConnectionCloseFrame<'a> {
            "Transport-layer `CONNECTION_CLOSE` (`0x1c`)." => Transport { "QUIC transport error code." => error_code: u64, "Triggering QUIC frame type (`0` if unknown)." => frame_type: u64, "UTF-8 diagnostic reason phrase." => reason: &'a [u8] };
            "Application-layer `CONNECTION_CLOSE` (`0x1d`, carrying an HTTP/3 error code)." => Application { "Application error code (see [`crate::error::H3ErrorCode`])." => error_code: u64, "UTF-8 diagnostic reason phrase." => reason: &'a [u8] };
        }
    }

    compact_items! {
        impl<'a> QuicPacketHeader<'a> {
            /// Returns the [`EncryptionLevel`] associated with this packet header, or `None` for `Retry` / `VersionNegotiation`.
            #[inline] pub const fn encryption_level(&self) -> Option<EncryptionLevel> {
                match self { Self::Initial { .. } => Some(EncryptionLevel::Initial), Self::ZeroRtt { .. } => Some(EncryptionLevel::ZeroRtt), Self::Handshake { .. } => Some(EncryptionLevel::Handshake), Self::ShortOneRtt { .. } => Some(EncryptionLevel::OneRtt), Self::Retry { .. } | Self::VersionNegotiation { .. } => None }
            }
            /// Returns an iterator over supported `u32` versions for a `VersionNegotiation` header.
            #[inline] pub fn version_list(&self) -> Option<VersionListIter<'a>> { match self { Self::VersionNegotiation { versions, .. } => Some(VersionListIter { data: versions }), _ => None } }
        }

        /// Zero-allocation iterator over `u32` versions in a [`QuicPacketHeader::VersionNegotiation`] packet.
        #[derive(Clone, Copy, Debug)] pub struct VersionListIter<'a> { data: &'a [u8] }
        impl Iterator for VersionListIter<'_> {
            type Item = u32;
            #[inline] fn next(&mut self) -> Option<Self::Item> { let (&chunk, rest) = self.data.split_first_chunk::<4>()?; self.data = rest; Some(u32::from_be_bytes(chunk)) }
            #[inline] fn size_hint(&self) -> (usize, Option<usize>) { (self.data.len() / 4, Some(self.data.len() / 4)) }
        }
        impl ExactSizeIterator for VersionListIter<'_> {}

        #[inline(always)] const fn long_pkt_type(v: u32, raw: u8, enc: bool) -> u8 { if v == QUIC_VERSION_2 { (if enc { raw + 1 } else { raw.wrapping_sub(1) }) & 3 } else { raw } }

        /// Parses a QUIC Long Header or Short Header packet header from `buf`, returning `(QuicPacketHeader, bytes_consumed)`.
        #[inline(always)] pub fn parse_quic_packet_header(buf: &[u8], expected_short_dcid_len: usize) -> Result<(QuicPacketHeader<'_>, usize), H3Error> {
            let &first = buf.first().ok_or(H3Error::Incomplete)?;
            if (first & 0x80) == 0 {
                bail_if!((first & 0x40) == 0 || (first & 0x18) != 0 || expected_short_dcid_len > MAX_CID_LEN, H3Error::InvalidQuicPacket);
                let header_len = 1 + expected_short_dcid_len;
                bail_if!(buf.len() < header_len, H3Error::Incomplete);
                return Ok((QuicPacketHeader::ShortOneRtt { spin_bit: (first & 0x20) != 0, key_phase: (first & 0x04) != 0, pn_len: (first & 0x03) + 1, dcid: &buf[1..header_len] }, header_len));
            }
            bail_if!(buf.len() < 7, H3Error::Incomplete);
            let (version, dcid_len) = (u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]), buf[5] as usize);
            bail_if!(version != 0 && dcid_len > MAX_CID_LEN, H3Error::InvalidQuicPacket);
            bail_if!(buf.len() < 7 + dcid_len, H3Error::Incomplete);
            let (dcid, mut pos) = (&buf[6..6 + dcid_len], 6 + dcid_len);
            let scid_len = buf[pos] as usize;
            pos += 1;
            bail_if!(version != 0 && scid_len > MAX_CID_LEN, H3Error::InvalidQuicPacket);
            bail_if!(buf.len() < pos + scid_len, H3Error::Incomplete);
            let scid = &buf[pos..pos + scid_len];
            pos += scid_len;
            if version == 0 {
                let versions = &buf[pos..];
                bail_if!(versions.is_empty() || (versions.len() & 3) != 0, H3Error::InvalidQuicPacket);
                return Ok((QuicPacketHeader::VersionNegotiation { dcid, scid, versions }, buf.len()));
            }
            bail_if!((first & 0x40) == 0, H3Error::InvalidQuicPacket);
            let (pkt_type, pn_len) = (long_pkt_type(version, (first >> 4) & 0x03, false), (first & 0x03) + 1);
            match pkt_type {
                0 => {
                    bail_if!((first & 0x0c) != 0, H3Error::InvalidQuicPacket);
                    let (token_len_u64, n1) = decode_varint(&buf[pos..])?;
                    pos += n1;
                    let token_len = usize::try_from(token_len_u64).map_err(|_| H3Error::InvalidQuicPacket)?;
                    bail_if!(buf.len() < pos.saturating_add(token_len), H3Error::Incomplete);
                    let token = &buf[pos..pos + token_len];
                    pos += token_len;
                    let (payload_len, n2) = decode_varint(&buf[pos..])?;
                    Ok((QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len }, pos + n2))
                }
                1 | 2 => {
                    bail_if!((first & 0x0c) != 0, H3Error::InvalidQuicPacket);
                    let (payload_len, n) = decode_varint(&buf[pos..])?;
                    Ok((if pkt_type == 1 { QuicPacketHeader::ZeroRtt { version, dcid, scid, payload_len, pn_len } } else { QuicPacketHeader::Handshake { version, dcid, scid, payload_len, pn_len } }, pos + n))
                }
                _ => {
                    bail_if!(buf.len() < pos + RETRY_INTEGRITY_TAG_LEN, H3Error::Incomplete);
                    let tag_start = buf.len() - RETRY_INTEGRITY_TAG_LEN;
                    bail_if!(tag_start == pos, H3Error::InvalidQuicPacket);
                    let mut integrity_tag = [0u8; RETRY_INTEGRITY_TAG_LEN];
                    integrity_tag.copy_from_slice(&buf[tag_start..]);
                    Ok((QuicPacketHeader::Retry { version, dcid, scid, retry_token: &buf[pos..tag_start], integrity_tag }, buf.len()))
                }
            }
        }

        #[inline(always)] fn write_long_prefix(first: u8, version: u32, dcid: &[u8], scid: &[u8], hdr: &mut [u8; 64]) -> usize {
            hdr[0] = first;
            hdr[1..5].copy_from_slice(&version.to_be_bytes());
            hdr[5] = dcid.len() as u8;
            let pos = 6 + dcid.len();
            hdr[6..pos].copy_from_slice(dcid);
            hdr[pos] = scid.len() as u8;
            hdr[pos + 1..pos + 1 + scid.len()].copy_from_slice(scid);
            pos + 1 + scid.len()
        }
        #[inline(always)] fn check_long_hdr(version: u32, dcid: &[u8], scid: &[u8], pn_len: u8) -> Result<(), H3Error> {
            bail_if!(version == 0 || dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len), H3Error::InvalidQuicPacket);
            Ok(())
        }

        /// Encodes a [`QuicPacketHeader`] into any [`ByteSink`], returning the number of bytes written.
        #[inline(always)] pub fn encode_quic_packet_header<S: ByteSink + ?Sized>(header: &QuicPacketHeader<'_>, out: &mut S) -> Result<usize, H3Error> {
            match *header {
                QuicPacketHeader::ShortOneRtt { spin_bit, key_phase, pn_len, dcid } => {
                    bail_if!(dcid.len() > MAX_CID_LEN || !(1..=4).contains(&pn_len), H3Error::InvalidQuicPacket);
                    let mut hdr = [0u8; 1 + MAX_CID_LEN];
                    hdr[0] = 0x40 | if spin_bit { 0x20 } else { 0 } | if key_phase { 0x04 } else { 0 } | (pn_len - 1);
                    hdr[1..1 + dcid.len()].copy_from_slice(dcid);
                    out.try_extend_from_slice(&hdr[..1 + dcid.len()])?;
                    Ok(1 + dcid.len())
                }
                QuicPacketHeader::Initial { version, dcid, scid, token, payload_len, pn_len } => {
                    check_long_hdr(version, dcid, scid, pn_len)?;
                    let mut hdr = [0u8; 64];
                    let mut pos = write_long_prefix(0xc0 | (long_pkt_type(version, 0, true) << 4) | (pn_len - 1), version, dcid, scid, &mut hdr);
                    if token.is_empty() {
                        hdr[pos] = 0;
                        pos += 1 + encode_varint(payload_len, &mut hdr[pos + 1..])?;
                        out.try_extend_from_slice(&hdr[..pos])?;
                        return Ok(pos);
                    }
                    pos += encode_varint(token.len() as u64, &mut hdr[pos..])?;
                    if pos + token.len() + 8 <= hdr.len() {
                        hdr[pos..pos + token.len()].copy_from_slice(token);
                        pos += token.len();
                        pos += encode_varint(payload_len, &mut hdr[pos..])?;
                        out.try_extend_from_slice(&hdr[..pos])?;
                        Ok(pos)
                    } else {
                        crate::write_atomic(out, |out| { out.reserve(pos + token.len() + 8); out.try_extend_from_slice(&hdr[..pos])?; out.try_extend_from_slice(token)?; encode_varint_vec(payload_len, out)?; Ok(()) })
                    }
                }
                QuicPacketHeader::ZeroRtt { version, dcid, scid, payload_len, pn_len } | QuicPacketHeader::Handshake { version, dcid, scid, payload_len, pn_len } => {
                    check_long_hdr(version, dcid, scid, pn_len)?;
                    let mut hdr = [0u8; 64];
                    let mut pos = write_long_prefix(0xc0 | (long_pkt_type(version, if matches!(*header, QuicPacketHeader::ZeroRtt { .. }) { 1 } else { 2 }, true) << 4) | (pn_len - 1), version, dcid, scid, &mut hdr);
                    pos += encode_varint(payload_len, &mut hdr[pos..])?;
                    out.try_extend_from_slice(&hdr[..pos])?;
                    Ok(pos)
                }
                QuicPacketHeader::Retry { version, dcid, scid, retry_token, integrity_tag } => {
                    check_long_hdr(version, dcid, scid, 1)?;
                    bail_if!(retry_token.is_empty(), H3Error::InvalidQuicPacket);
                    let mut hdr = [0u8; 64];
                    let pos = write_long_prefix(0xc0 | (long_pkt_type(version, 3, true) << 4), version, dcid, scid, &mut hdr);
                    crate::write_atomic(out, |out| { out.reserve(pos + retry_token.len() + RETRY_INTEGRITY_TAG_LEN); for p in [&hdr[..pos], retry_token, &integrity_tag] { out.try_extend_from_slice(p)?; } Ok(()) })
                }
                QuicPacketHeader::VersionNegotiation { dcid, scid, versions } => {
                    bail_if!(dcid.len() > 255 || scid.len() > 255 || versions.is_empty() || (versions.len() & 3) != 0, H3Error::InvalidQuicPacket);
                    crate::write_atomic(out, |out| {
                        out.reserve(7 + dcid.len() + scid.len() + versions.len());
                        for p in [&[0x80, 0, 0, 0, 0, dcid.len() as u8][..], dcid, &[scid.len() as u8], scid, versions] { out.try_extend_from_slice(p)?; }
                        Ok(())
                    })
                }
            }
        }

        /// Detects an RFC 9000 §10.3 Stateless Reset datagram in constant time over the trailing 16-byte token.
        #[inline] pub fn detect_stateless_reset(datagram: &[u8], expected_token: &[u8; STATELESS_RESET_TOKEN_LEN]) -> bool {
            datagram.len() >= MIN_STATELESS_RESET_LEN && (datagram[0] & 0xc0) == 0x40 && datagram[datagram.len() - STATELESS_RESET_TOKEN_LEN..].iter().zip(expected_token).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0
        }

        /// Parses an RFC 9000 §19.19 `CONNECTION_CLOSE` frame from `buf`.
        pub fn parse_connection_close(buf: &[u8]) -> Result<(ConnectionCloseFrame<'_>, usize), H3Error> {
            let (ty, mut pos) = decode_varint(buf)?;
            bail_if!(ty != FRAME_CONNECTION_CLOSE_TRANSPORT && ty != FRAME_CONNECTION_CLOSE_APP, H3Error::InvalidConnectionClose);
            let (error_code, n1) = decode_varint(&buf[pos..])?;
            pos += n1;
            let frame_type = if ty == FRAME_CONNECTION_CLOSE_TRANSPORT { let (ft, n2) = decode_varint(&buf[pos..])?; pos += n2; Some(ft) } else { None };
            let (reason_len_u64, n3) = decode_varint(&buf[pos..])?;
            pos += n3;
            let reason_len = usize::try_from(reason_len_u64).map_err(|_| H3Error::InvalidConnectionClose)?;
            bail_if!(buf.len() < pos.saturating_add(reason_len), H3Error::Incomplete);
            let reason = &buf[pos..pos + reason_len];
            Ok((frame_type.map_or(ConnectionCloseFrame::Application { error_code, reason }, |frame_type| ConnectionCloseFrame::Transport { error_code, frame_type, reason }), pos + reason_len))
        }

        /// Encodes an RFC 9000 §19.19 `CONNECTION_CLOSE` frame into any [`ByteSink`].
        pub fn encode_connection_close<S: ByteSink + ?Sized>(frame: &ConnectionCloseFrame<'_>, out: &mut S) -> Result<usize, H3Error> {
            let (ty, error_code, frame_type, reason) = match *frame {
                ConnectionCloseFrame::Transport { error_code, frame_type, reason } => (FRAME_CONNECTION_CLOSE_TRANSPORT, error_code, Some(frame_type), reason),
                ConnectionCloseFrame::Application { error_code, reason } => (FRAME_CONNECTION_CLOSE_APP, error_code, None, reason),
            };
            crate::write_atomic(out, |out| {
                encode_varint_vec(ty, out)?;
                encode_varint_vec(error_code, out)?;
                if let Some(ft) = frame_type { encode_varint_vec(ft, out)?; }
                encode_varint_vec(reason.len() as u64, out)?;
                out.try_extend_from_slice(reason)?;
                Ok(())
            })
        }

        /// Returns `true` if `method` is an RFC 9110 §9.2.1 safe HTTP method permitted on `0-RTT`.
        #[inline] pub fn is_safe_zero_rtt_method(method: &[u8]) -> bool { matches!(method, b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE") }

        /// RFC 9000 / RFC 9001 QUIC encryption-level and anti-amplification lifecycle state machine.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct QuicLifecycle {
            level: EncryptionLevel, zero_rtt_accepted: bool, alpn_h3_negotiated: bool, handshake_confirmed: bool, address_validated: bool,
            bytes_received_before_validation: u64, bytes_sent_before_validation: u64, key_phase: bool, key_updates: u32,
            zero_rtt_policy: ZeroRttPolicy, path_challenges_pending: u32, migrations_completed: u32, closed: bool,
        }
        impl_default! { QuicLifecycle => Self::new(ZeroRttPolicy::RejectNonIdempotent); }

        impl QuicLifecycle {
            /// Creates a new [`QuicLifecycle`] starting at [`EncryptionLevel::Initial`].
            pub const fn new(zero_rtt_policy: ZeroRttPolicy) -> Self {
                Self { level: EncryptionLevel::Initial, zero_rtt_accepted: false, alpn_h3_negotiated: false, handshake_confirmed: false, address_validated: false, bytes_received_before_validation: 0, bytes_sent_before_validation: 0, key_phase: false, key_updates: 0, zero_rtt_policy, path_challenges_pending: 0, migrations_completed: 0, closed: false }
            }
            /// Creates a [`QuicLifecycle`] already confirmed at [`EncryptionLevel::OneRtt`].
            pub const fn established(zero_rtt_policy: ZeroRttPolicy) -> Self {
                let mut s = Self::new(zero_rtt_policy);
                (s.level, s.alpn_h3_negotiated, s.handshake_confirmed, s.address_validated) = (EncryptionLevel::OneRtt, true, true, true);
                s
            }
            pub_getters! {
                "Returns the active [`EncryptionLevel`]." => pub const fn level(&self) -> EncryptionLevel { self.level };
                "Returns `true` if `0-RTT` early-data has been accepted on this connection." => pub const fn zero_rtt_accepted(&self) -> bool { self.zero_rtt_accepted };
                "Returns the effective [`EncryptionLevel`] for incoming application stream data (`ZeroRtt` during `ZeroRtt` or pre-confirmation `Handshake` with accepted `0-RTT`, `OneRtt` once confirmed)." => pub const fn app_data_level(&self) -> Option<EncryptionLevel> {
                    match self.level { EncryptionLevel::OneRtt => Some(EncryptionLevel::OneRtt), EncryptionLevel::ZeroRtt => Some(EncryptionLevel::ZeroRtt), EncryptionLevel::Handshake if self.zero_rtt_accepted => Some(EncryptionLevel::ZeroRtt), _ => None }
                };
                "Returns `true` if TLS ALPN `h3` has been negotiated." => pub const fn alpn_h3_negotiated(&self) -> bool { self.alpn_h3_negotiated };
                "Returns `true` if the TLS 1.3 handshake has been confirmed (`1-RTT` active)." => pub const fn handshake_confirmed(&self) -> bool { self.handshake_confirmed };
                "Returns `true` if the peer address has been validated." => pub const fn address_validated(&self) -> bool { self.address_validated };
                "Returns the current `1-RTT` key phase bit." => pub const fn key_phase(&self) -> bool { self.key_phase };
                "Returns the number of `1-RTT` key-phase flips observed." => pub const fn key_updates(&self) -> u32 { self.key_updates };
                "Returns the active [`ZeroRttPolicy`]." => pub const fn zero_rtt_policy(&self) -> ZeroRttPolicy { self.zero_rtt_policy };
                "Returns the number of completed connection migrations." => pub const fn migrations_completed(&self) -> u32 { self.migrations_completed };
                "Returns `true` if the connection has been closed." => pub const fn is_closed(&self) -> bool { self.closed };
                "Returns remaining bytes transmittable before address validation (`u64::MAX` once validated)." => pub const fn remaining_amplification_budget(&self) -> u64 {
                    if self.address_validated { u64::MAX } else { self.bytes_received_before_validation.saturating_mul(ANTI_AMPLIFICATION_FACTOR).saturating_sub(self.bytes_sent_before_validation) }
                };
                "Checks whether `len` bytes can be sent under the RFC 9000 §8.1 3x anti-amplification rule." => pub const fn can_send_bytes(&self, len: usize) -> bool { (len as u64) <= self.remaining_amplification_budget() };
                "Internal closed check." => const fn ensure_open(&self) -> Result<(), H3Error> { if self.closed { Err(H3Error::ConnectionClosed) } else { Ok(()) } };
            }
            pub_getters! {
                "Checks whether an HTTP method is allowed at a specific [`EncryptionLevel`]." => pub fn check_method_allowed_at_level(&self, level: EncryptionLevel, method: &[u8]) -> Result<(), H3Error> {
                    let ok = level != EncryptionLevel::ZeroRtt || match self.zero_rtt_policy { ZeroRttPolicy::AllowAll => true, ZeroRttPolicy::Disabled => false, ZeroRttPolicy::RejectNonIdempotent => is_safe_zero_rtt_method(method) };
                    if ok { Ok(()) } else { Err(H3Error::ZeroRttReplayRejected) }
                };
                "Checks whether an HTTP method is allowed at the current encryption level." => pub fn check_method_allowed(&self, method: &[u8]) -> Result<(), H3Error> { self.check_method_allowed_at_level(self.app_data_level().unwrap_or(self.level), method) };
            }
            pub_getters! {
                "Records `len` bytes received from an unvalidated peer to credit the 3x anti-amplification budget." => pub fn record_received_bytes(&mut self, len: usize) { if !self.address_validated { self.bytes_received_before_validation = self.bytes_received_before_validation.saturating_add(len as u64); } };
                "Marks the peer address as validated." => pub fn validate_address(&mut self) { self.address_validated = true; };
                "Records a `PATH_CHALLENGE` sent during RFC 9000 §9 connection migration." => pub fn on_path_challenge(&mut self) { self.path_challenges_pending = self.path_challenges_pending.saturating_add(1); };
                "Marks the connection closed after receiving a `CONNECTION_CLOSE` frame." => pub fn on_connection_close(&mut self, _frame: &ConnectionCloseFrame<'_>) { self.closed = true; };
                "Marks the connection closed after detecting a verified Stateless Reset." => pub fn on_stateless_reset(&mut self) { self.closed = true; };
                "Processes an incoming client `Initial` packet datagram, enforcing RFC 9000 §14.1 (`>= 1200` bytes). Unverified tokens never bypass anti-amplification." => pub fn on_client_initial(&mut self, datagram_len: usize, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> { self.on_client_initial_with_verified_token(datagram_len, header, false) };
                "Accepts an incoming `0-RTT` early-data packet during `Initial`, `ZeroRtt`, or pre-confirmation `Handshake` per RFC 9001 §4.6." => pub fn on_zero_rtt_packet(&mut self, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> {
                    self.ensure_open()?;
                    bail_if!(!matches!(header, QuicPacketHeader::ZeroRtt { .. }) || self.level == EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState);
                    bail_if!(self.zero_rtt_policy == ZeroRttPolicy::Disabled, H3Error::ZeroRttReplayRejected);
                    self.zero_rtt_accepted = true;
                    if self.level == EncryptionLevel::Initial { self.level = EncryptionLevel::ZeroRtt; }
                    Ok(())
                };
                "Advances the lifecycle into [`EncryptionLevel::Handshake`] upon TLS 1.3 ALPN negotiation (`b\"h3\"`) without bypassing RFC 9000 §8.1 address validation." => pub fn on_handshake_alpn(&mut self, alpn: &[u8]) -> Result<(), H3Error> {
                    self.ensure_open()?;
                    bail_if!(alpn != ALPN_H3, H3Error::InvalidAlpn);
                    bail_if!(self.level == EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState);
                    (self.alpn_h3_negotiated, self.level) = (true, EncryptionLevel::Handshake);
                    Ok(())
                };
                "Processes an authenticated client `Handshake` packet, validating the peer address per RFC 9000 §8.1." => pub fn on_client_handshake(&mut self, header: &QuicPacketHeader<'_>) -> Result<(), H3Error> {
                    self.ensure_open()?;
                    bail_if!(!matches!(header, QuicPacketHeader::Handshake { .. }) || !self.alpn_h3_negotiated || self.level != EncryptionLevel::Handshake, H3Error::InvalidEncryptionState);
                    self.address_validated = true;
                    Ok(())
                };
                "Confirms the TLS 1.3 handshake and transitions from [`EncryptionLevel::Handshake`] to [`EncryptionLevel::OneRtt`]." => pub fn confirm_handshake(&mut self) -> Result<(), H3Error> {
                    self.ensure_open()?;
                    bail_if!(!self.alpn_h3_negotiated || self.level != EncryptionLevel::Handshake, H3Error::InvalidEncryptionState);
                    (self.handshake_confirmed, self.address_validated, self.level) = (true, true, EncryptionLevel::OneRtt);
                    Ok(())
                };
                "Completes a pending `PATH_RESPONSE` and increments the connection migration counter." => pub fn on_path_response_migrated(&mut self) -> Result<(), H3Error> {
                    self.ensure_open()?;
                    bail_if!(self.path_challenges_pending == 0, H3Error::InvalidEncryptionState);
                    (self.path_challenges_pending, self.migrations_completed) = (self.path_challenges_pending - 1, self.migrations_completed.saturating_add(1));
                    Ok(())
                };
            }
            /// Processes an incoming client `Initial` packet datagram with an explicit token verification result.
            /// Marks the peer address as validated only when `token_verified` is `true` and the packet carries a non-empty token.
            pub fn on_client_initial_with_verified_token(&mut self, datagram_len: usize, header: &QuicPacketHeader<'_>, token_verified: bool) -> Result<(), H3Error> {
                self.ensure_open()?;
                let QuicPacketHeader::Initial { token, .. } = header else { return Err(H3Error::InvalidEncryptionState) };
                bail_if!(datagram_len < MIN_INITIAL_DATAGRAM_LEN, H3Error::InitialDatagramTooSmall);
                if !self.address_validated {
                    self.bytes_received_before_validation = self.bytes_received_before_validation.saturating_add(datagram_len as u64);
                    if token_verified && !token.is_empty() { self.address_validated = true; }
                }
                Ok(())
            }
            /// Accounts for `len` bytes sent to the peer, rejecting sends beyond the 3x budget before address validation.
            pub fn record_sent_bytes(&mut self, len: usize) -> Result<(), H3Error> {
                self.ensure_open()?;
                if !self.address_validated {
                    let next = self.bytes_sent_before_validation.saturating_add(len as u64);
                    bail_if!(next > self.bytes_received_before_validation.saturating_mul(ANTI_AMPLIFICATION_FACTOR), H3Error::AntiAmplificationLimit);
                    self.bytes_sent_before_validation = next;
                }
                Ok(())
            }
            /// Processes a `1-RTT` Short Header packet, returning `Ok(true)` if the key phase bit flipped.
            pub fn on_short_header(&mut self, header: &QuicPacketHeader<'_>) -> Result<bool, H3Error> {
                self.ensure_open()?;
                let QuicPacketHeader::ShortOneRtt { key_phase, .. } = *header else { return Err(H3Error::InvalidEncryptionState) };
                bail_if!(self.level != EncryptionLevel::OneRtt, H3Error::InvalidEncryptionState);
                let flipped = key_phase != self.key_phase;
                if flipped { (self.key_phase, self.key_updates) = (key_phase, self.key_updates.saturating_add(1)); }
                Ok(flipped)
            }
        }
    }
}

#[cfg(feature = "tokio-quiche")]
pub use conn::transport::TokioQuicheTransport;
pub use conn::transport::{self, H3TransportDriver, QuicTransport, TransportEvent};
pub use conn::{H3Config, H3Connection, H3Event, H3Role, PeerSettings};
pub use error::{H3Error, H3ErrorCode, H3ErrorScope, QuicTransportErrorCode};
pub use frame::{decode_h3_datagram, encode_h3_datagram, encode_h3_frame, encode_h3_settings, parse_h3_frame, H3Frame, H3FrameHeader, H3FrameType, H3Priority, H3Setting, H3SettingId, H3SettingsIter, UniStreamType};
pub use huffman::{huffman_decode, huffman_encode, huffman_encode_into, huffman_encoded_len};
pub use marbhttp_header_secure::{ByteSink, SinkOverflow, SliceSink};
pub use qpack::{
    decode_decoder_instruction, decode_encoder_instruction, decode_prefixed_int, encode_decoder_instruction, encode_decoder_instruction_into, encode_encoder_instruction, encode_encoder_instruction_into,
    encode_prefixed_int, encode_prefixed_int_into, static_entry, static_lookup, IndexingMode, QpackDecodeStatus, QpackDecoder, QpackDecoderInstruction, QpackDynamicTable, QpackEncoder, QpackEncoderInstruction,
    QpackScratch, DEFAULT_QPACK_TABLE_CAPACITY, QPACK_ENTRY_OVERHEAD, QPACK_STATIC_TABLE,
};
pub use quic::{
    detect_stateless_reset, encode_connection_close, encode_quic_packet_header, is_safe_zero_rtt_method, parse_connection_close, parse_quic_packet_header, ConnectionCloseFrame, EncryptionLevel, QuicLifecycle,
    QuicPacketHeader, VersionListIter, ZeroRttPolicy, ALPN_H3, ANTI_AMPLIFICATION_FACTOR, FRAME_CONNECTION_CLOSE_APP, FRAME_CONNECTION_CLOSE_TRANSPORT, MAX_CID_LEN, MIN_INITIAL_DATAGRAM_LEN, MIN_STATELESS_RESET_LEN,
    QUIC_VERSION_1, QUIC_VERSION_2, RETRY_INTEGRITY_TAG_LEN, STATELESS_RESET_TOKEN_LEN,
};
pub use validate::{validate_h3_request, validate_h3_response, validate_h3_trailers, Framing, H3RequestHead, H3ResponseHead, RequestMethod};
pub use varint::{decode_varint, decode_varint_minimal, encode_varint, encode_varint_vec, varint_len, MAX_CLIENT_BIDI_STREAM_ID, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B, MAX_VARINT_4B};
