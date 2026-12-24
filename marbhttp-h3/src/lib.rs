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
pub mod qpack;
pub mod quic;

#[inline(always)]
pub(crate) fn write_atomic<S: marbhttp_header_secure::ByteSink + ?Sized, F: FnOnce(&mut S) -> Result<(), error::H3Error>>(out: &mut S, f: F) -> Result<usize, error::H3Error> {
    let start = out.len();
    match f(out) {
        Ok(()) => Ok(out.len() - start),
        Err(e) => {
            out.truncate(start);
            Err(e)
        }
    }
}

pub(crate) mod map {
    use alloc::vec::Vec;

    /// Lazily allocated O(1) open-addressed flat hash map keyed by `u64` (linear probing + backward-shift delete, zero tombstones).
    #[derive(Clone, Debug)]
    pub(crate) struct U64Map<V> {
        slots: Vec<Option<(u64, V)>>,
        len: usize,
    }

    impl<V> Default for U64Map<V> {
        #[inline]
        fn default() -> Self {
            Self::new()
        }
    }

    impl<V> U64Map<V> {
        #[inline(always)]
        pub(crate) const fn new() -> Self {
            Self { slots: Vec::new(), len: 0 }
        }

        #[inline(always)]
        pub(crate) const fn len(&self) -> usize {
            self.len
        }

        #[inline(always)]
        pub(crate) const fn is_empty(&self) -> bool {
            self.len == 0
        }

        #[inline(always)]
        const fn bucket(key: u64, mask: usize) -> usize {
            ((key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as usize) & mask
        }

        #[inline(always)]
        pub(crate) fn get(&self, key: u64) -> Option<&V> {
            if self.len == 0 {
                return None;
            }
            let mask = self.slots.len() - 1;
            let mut i = Self::bucket(key, mask);
            while let Some((k, v)) = &self.slots[i] {
                if *k == key {
                    return Some(v);
                }
                i = (i + 1) & mask;
            }
            None
        }

        #[inline(always)]
        pub(crate) fn contains_key(&self, key: u64) -> bool {
            self.get(key).is_some()
        }

        #[inline(always)]
        pub(crate) fn get_mut(&mut self, key: u64) -> Option<&mut V> {
            if self.len == 0 {
                return None;
            }
            let mask = self.slots.len() - 1;
            let mut i = Self::bucket(key, mask);
            loop {
                match &self.slots[i] {
                    Some((k, _)) if *k == key => return self.slots[i].as_mut().map(|(_, v)| v),
                    Some(_) => i = (i + 1) & mask,
                    None => return None,
                }
            }
        }

        #[cold]
        #[inline(never)]
        fn grow(&mut self) {
            let new_cap = (self.slots.len() * 2).max(16);
            let mut next: Vec<Option<(u64, V)>> = Vec::with_capacity(new_cap);
            next.resize_with(new_cap, || None);
            let mask = new_cap - 1;
            for (k, v) in self.slots.drain(..).flatten() {
                let mut i = Self::bucket(k, mask);
                while next[i].is_some() {
                    i = (i + 1) & mask;
                }
                next[i] = Some((k, v));
            }
            self.slots = next;
        }

        #[inline]
        pub(crate) fn insert(&mut self, key: u64, value: V) -> Option<V> {
            if self.slots.is_empty() || (self.len + 1) * 4 > self.slots.len() * 3 {
                self.grow();
            }
            let mask = self.slots.len() - 1;
            let mut i = Self::bucket(key, mask);
            while let Some((k, v)) = &mut self.slots[i] {
                if *k == key {
                    return Some(core::mem::replace(v, value));
                }
                i = (i + 1) & mask;
            }
            self.slots[i] = Some((key, value));
            self.len += 1;
            None
        }

        #[inline]
        pub(crate) fn get_or_insert_with<F: FnOnce() -> V>(&mut self, key: u64, f: F) -> &mut V {
            if self.slots.is_empty() || (self.len + 1) * 4 > self.slots.len() * 3 {
                self.grow();
            }
            let mask = self.slots.len() - 1;
            let mut i = Self::bucket(key, mask);
            loop {
                match &self.slots[i] {
                    Some((k, _)) if *k == key => return self.slots[i].as_mut().map(|(_, v)| v).unwrap(),
                    Some(_) => i = (i + 1) & mask,
                    None => {
                        self.slots[i] = Some((key, f()));
                        self.len += 1;
                        return self.slots[i].as_mut().map(|(_, v)| v).unwrap();
                    }
                }
            }
        }

        #[inline]
        pub(crate) fn remove(&mut self, key: u64) -> Option<V> {
            if self.len == 0 {
                return None;
            }
            let mask = self.slots.len() - 1;
            let mut i = Self::bucket(key, mask);
            loop {
                match &self.slots[i] {
                    Some((k, _)) if *k == key => break,
                    Some(_) => i = (i + 1) & mask,
                    None => return None,
                }
            }
            let removed = self.slots[i].take().map(|(_, v)| v);
            self.len -= 1;
            let mut hole = i;
            let mut cur = (hole + 1) & mask;
            while let Some((k, _)) = &self.slots[cur] {
                let home = Self::bucket(*k, mask);
                let dist_cur = cur.wrapping_sub(home) & mask;
                let dist_hole = hole.wrapping_sub(home) & mask;
                if dist_hole < dist_cur {
                    self.slots[hole] = self.slots[cur].take();
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            removed
        }
    }

    /// Lazily allocated O(1) open-addressed flat hash set keyed by `u64`.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct U64Set {
        inner: U64Map<()>,
    }

    impl U64Set {
        #[inline(always)]
        pub(crate) const fn new() -> Self {
            Self { inner: U64Map::new() }
        }
        #[inline(always)]
        pub(crate) const fn len(&self) -> usize {
            self.inner.len()
        }
        #[inline(always)]
        pub(crate) fn contains(&self, key: u64) -> bool {
            self.inner.contains_key(key)
        }
        #[inline]
        pub(crate) fn insert(&mut self, key: u64) -> bool {
            self.inner.insert(key, ()).is_none()
        }
        #[inline]
        pub(crate) fn remove(&mut self, key: u64) -> bool {
            self.inner.remove(key).is_some()
        }
    }
}

/// RFC 9114 §8 HTTP/3, RFC 9204 §8 QPACK, and RFC 9000 §20 QUIC error codes and crate error type.
pub mod error {
    use core::fmt;
    use marbhttp_header_secure::{SecureError, SinkOverflow};

    macro_rules! define_wire_codes {
        ($(#[$meta:meta])* pub enum $ty:ident { $($var:ident = $code:literal => $name:literal, $doc:literal;)* } $(extra: $(#[$em:meta])* $ev:ident($et:ty), $efp:pat => $efe:expr, $etp:pat => $ete:expr, $edp:pat => $ede:expr;)?) => {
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
            impl fmt::Display for $ty {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    match *self { $(Self::$var => f.write_str($name),)* $($edp => ($ede)(f),)? Self::Unknown(v) => write!(f, "UNKNOWN({v:#x})") }
                }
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

    /// RFC 9114 / RFC 9204 error scope indicating whether an [`H3Error`] terminates the connection or only a single stream.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum H3ErrorScope {
        /// Connection-level error: endpoint must close the QUIC connection (`CONNECTION_CLOSE`).
        Connection,
        /// Stream-level error: only the affected stream is reset (`RESET_STREAM` / `STOP_SENDING`).
        Stream,
        /// Local or transient operational error (e.g. `Incomplete` input or caller `BufferTooSmall`).
        Local,
    }

    macro_rules! define_h3_errors {
        ($($var:ident => ($code:ident, $scope:ident, $msg:literal);)*) => {
            /// Unified error type returned by `marbhttp-h3` QUIC, QPACK, framing, validation, and connection APIs.
            #[non_exhaustive]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub enum H3Error { $(#[doc = $msg] $var,)* /// Security violation reported by `marbhttp-header-secure`.
                HeaderSecurity(SecureError) }
            impl H3Error {
                /// Maps this error to the corresponding RFC 9114 / RFC 9204 [`H3ErrorCode`].
                #[inline]
                pub const fn h3_error_code(self) -> H3ErrorCode { match self { $(Self::$var => H3ErrorCode::$code,)* Self::HeaderSecurity(_) => H3ErrorCode::MessageError } }
                /// Returns the RFC 9114 / RFC 9204 [`H3ErrorScope`] (`Connection`, `Stream`, or `Local`) for this error.
                #[inline]
                pub const fn scope(self) -> H3ErrorScope { match self { $(Self::$var => H3ErrorScope::$scope,)* Self::HeaderSecurity(_) => H3ErrorScope::Stream } }
                /// Returns `true` if this error requires closing the entire HTTP/3 connection.
                #[inline]
                pub const fn is_connection_error(self) -> bool { matches!(self.scope(), H3ErrorScope::Connection) }
                /// Returns `true` if this error is scoped to a single HTTP/3 stream.
                #[inline]
                pub const fn is_stream_error(self) -> bool { matches!(self.scope(), H3ErrorScope::Stream) }
            }
            impl fmt::Display for H3Error {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    match self { $(Self::$var => f.write_str($msg),)* Self::HeaderSecurity(e) => write!(f, "HTTP/3 header security error: {e}") }
                }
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
        RequestRejected => (RequestRejected, Stream, "HTTP/3 request rejected");
        InvalidConnectionClose => (GeneralProtocolError, Connection, "malformed QUIC CONNECTION_CLOSE frame"); FrameUnexpected => (FrameUnexpected, Connection, "unexpected HTTP/3 frame or reserved HTTP/2 frame type");
        FrameError => (FrameError, Connection, "malformed HTTP/3 frame"); FrameTooLarge => (ExcessiveLoad, Connection, "HTTP/3 frame payload exceeds configured limit");
        DuplicateCriticalStream => (StreamCreationError, Connection, "duplicate critical HTTP/3 unidirectional stream"); StreamCreationError => (StreamCreationError, Connection, "disallowed HTTP/3 unidirectional stream type for peer role");
        ClosedCriticalStream => (ClosedCriticalStream, Connection, "critical HTTP/3 unidirectional stream closed");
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

    impl From<SecureError> for H3Error {
        #[inline]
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

    /// Returns the encoded byte length (`1`, `2`, `4`, or `8`) for `v`, or `None` if `v > MAX_VARINT`.
    #[inline]
    pub const fn varint_len(v: u64) -> Option<usize> {
        if v <= MAX_VARINT_1B {
            Some(1)
        } else if v <= MAX_VARINT_2B {
            Some(2)
        } else if v <= MAX_VARINT_4B {
            Some(4)
        } else if v <= MAX_VARINT {
            Some(8)
        } else {
            None
        }
    }

    /// Decodes an RFC 9000 §16 QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`.
    #[inline(always)]
    pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), H3Error> {
        if let Some(&chunk) = buf.first_chunk::<8>() {
            let first = chunk[0];
            let tag = first >> 6;
            if tag == 0 {
                return Ok((first as u64, 1));
            }
            let len = 1usize << tag;
            let shift = 64 - (len * 8);
            let val = (u64::from_be_bytes(chunk) & 0x3fff_ffff_ffff_ffff) >> shift;
            return Ok((val, len));
        }
        let &first = buf.first().ok_or(H3Error::Incomplete)?;
        match first >> 6 {
            0 => Ok((first as u64, 1)),
            1 => buf.first_chunk::<2>().ok_or(H3Error::Incomplete).map(|&c| ((u16::from_be_bytes(c) & 0x3fff) as u64, 2)),
            2 => buf.first_chunk::<4>().ok_or(H3Error::Incomplete).map(|&c| ((u32::from_be_bytes(c) & 0x3fff_ffff) as u64, 4)),
            _ => Err(H3Error::Incomplete),
        }
    }

    /// Decodes a QUIC variable-length integer and verifies that it used the minimal-length encoding.
    #[inline]
    pub fn decode_varint_minimal(buf: &[u8]) -> Result<(u64, usize), H3Error> {
        let (val, len) = decode_varint(buf)?;
        bail_if!(len != varint_len(val).ok_or(H3Error::VarIntOverflow)?, H3Error::NonMinimalVarInt);
        Ok((val, len))
    }

    /// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer into `out`, returning bytes written.
    #[inline(always)]
    pub fn encode_varint(v: u64, out: &mut [u8]) -> Result<usize, H3Error> {
        if v <= MAX_VARINT_1B {
            *out.first_mut().ok_or(H3Error::BufferTooSmall)? = v as u8;
            Ok(1)
        } else if v <= MAX_VARINT_2B {
            *out.first_chunk_mut::<2>().ok_or(H3Error::BufferTooSmall)? = ((v as u16) | 0x4000).to_be_bytes();
            Ok(2)
        } else if v <= MAX_VARINT_4B {
            *out.first_chunk_mut::<4>().ok_or(H3Error::BufferTooSmall)? = ((v as u32) | 0x8000_0000).to_be_bytes();
            Ok(4)
        } else if v <= MAX_VARINT {
            *out.first_chunk_mut::<8>().ok_or(H3Error::BufferTooSmall)? = (v | 0xc000_0000_0000_0000).to_be_bytes();
            Ok(8)
        } else {
            Err(H3Error::VarIntOverflow)
        }
    }

    /// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer and appends it to any [`ByteSink`].
    #[inline(always)]
    pub fn encode_varint_vec<S: ByteSink + ?Sized>(v: u64, out: &mut S) -> Result<usize, H3Error> {
        if v <= MAX_VARINT_1B {
            out.try_push(v as u8)?;
            return Ok(1);
        }
        let mut tmp = [0u8; 8];
        let n = encode_varint(v, &mut tmp)?;
        out.try_extend_from_slice(&tmp[..n])?;
        Ok(n)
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

    impl H3FrameType {
        /// Returns `true` if `raw` is a reserved HTTP/2 frame type forbidden in HTTP/3.
        #[inline]
        pub const fn is_reserved_h2(raw: u64) -> bool {
            matches!(raw, 0x02 | 0x06 | 0x08 | 0x09)
        }
        /// Returns `true` if `raw` matches the RFC 9114 §7.2.8 GREASE formula `0x1f * N + 0x21`.
        #[inline]
        pub const fn is_grease(raw: u64) -> bool {
            raw >= 0x21 && (raw - 0x21).is_multiple_of(0x1f)
        }
    }

    doc_struct! {
        /// Decoded RFC 9114 §7.1 HTTP/3 frame header (`Type` + `Length`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H3FrameHeader { "Frame type." => pub frame_type: H3FrameType, "Payload length in bytes." => pub length: u64 }
    }

    impl H3FrameHeader {
        /// Decodes an HTTP/3 frame header from `buf`, returning `(H3FrameHeader, bytes_consumed)`.
        #[inline(always)]
        pub fn decode(buf: &[u8]) -> Result<(Self, usize), H3Error> {
            let &first = buf.first().ok_or(H3Error::Incomplete)?;
            let (frame_type, n1) = if first < 64 {
                (H3FrameType::from_u64(first as u64)?, 1)
            } else {
                let (raw_type, n) = decode_varint(buf)?;
                (H3FrameType::from_u64(raw_type)?, n)
            };
            let (length, n2) = decode_varint(&buf[n1..])?;
            Ok((Self { frame_type, length }, n1 + n2))
        }

        /// Encodes this frame header into `out`, returning the number of bytes written.
        #[inline(always)]
        pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, H3Error> {
            let mut tmp = [0u8; 16];
            let n1 = encode_varint(self.frame_type.as_u64(), &mut tmp)?;
            let n2 = encode_varint(self.length, &mut tmp[n1..])?;
            out.try_extend_from_slice(&tmp[..n1 + n2])?;
            Ok(n1 + n2)
        }
    }

    define_varint_enum! {
        /// RFC 9114 §7.2.4.1 / RFC 9204 §5 / RFC 9220 §3 HTTP/3 `SETTINGS` parameter identifiers.
        pub enum H3SettingId {
            QpackMaxTableCapacity = 0x01, "`0x01`: `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.";
            MaxFieldSectionSize = 0x06, "`0x06`: `SETTINGS_MAX_FIELD_SECTION_SIZE`."; QpackBlockedStreams = 0x07, "`0x07`: `SETTINGS_QPACK_BLOCKED_STREAMS`.";
            EnableConnectProtocol = 0x08, "`0x08`: `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220).";
            H3Datagram = 0x33, "`0x33`: `SETTINGS_H3_DATAGRAM` (RFC 9297).";
        }
        reject 0x02..=0x05 => H3Error::SettingsError;
    }

    doc_struct! {
        /// A single HTTP/3 `SETTINGS` identifier/value pair.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct H3Setting { "Setting identifier." => pub id: H3SettingId, "Setting value." => pub value: u64 }
    }

    /// Zero-allocation iterator over `SETTINGS` pairs in a `SETTINGS` frame payload.
    #[derive(Clone, Copy, Debug)]
    pub struct H3SettingsIter<'a> {
        buf: &'a [u8],
    }

    impl<'a> H3SettingsIter<'a> {
        /// Creates a new [`H3SettingsIter`] over `payload`.
        #[inline]
        pub const fn new(payload: &'a [u8]) -> Self {
            Self { buf: payload }
        }
        #[inline]
        fn parse_next(&mut self) -> Result<H3Setting, H3Error> {
            let (raw_id, n1) = decode_varint(self.buf).map_err(|_| H3Error::FrameError)?;
            let id = H3SettingId::from_u64(raw_id)?;
            let (value, n2) = decode_varint(&self.buf[n1..]).map_err(|_| H3Error::FrameError)?;
            bail_if!(matches!(id, H3SettingId::EnableConnectProtocol | H3SettingId::H3Datagram) && value > 1, H3Error::SettingsError);
            self.buf = &self.buf[n1 + n2..];
            Ok(H3Setting { id, value })
        }
    }

    impl Iterator for H3SettingsIter<'_> {
        type Item = Result<H3Setting, H3Error>;
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            (!self.buf.is_empty()).then(|| self.parse_next().inspect_err(|_| self.buf = &[]))
        }
    }

    /// Encodes a slice of [`H3Setting`] entries into a complete `SETTINGS` HTTP/3 frame in `out` with zero temporary allocations.
    pub fn encode_h3_settings<S: ByteSink + ?Sized>(settings: &[H3Setting], out: &mut S) -> Result<usize, H3Error> {
        let mut payload_len = 0u64;
        for s in settings {
            bail_if!(matches!(s.id, H3SettingId::Unknown(0x02..=0x05)), H3Error::SettingsError);
            bail_if!(matches!(s.id, H3SettingId::EnableConnectProtocol | H3SettingId::H3Datagram) && s.value > 1, H3Error::SettingsError);
            let n1 = varint_len(s.id.as_u64()).ok_or(H3Error::VarIntOverflow)? as u64;
            let n2 = varint_len(s.value).ok_or(H3Error::VarIntOverflow)? as u64;
            payload_len = payload_len.checked_add(n1 + n2).ok_or(H3Error::FrameTooLarge)?;
        }
        crate::write_atomic(out, |out| {
            H3FrameHeader { frame_type: H3FrameType::Settings, length: payload_len }.encode(out)?;
            for s in settings {
                encode_varint_vec(s.id.as_u64(), out)?;
                encode_varint_vec(s.value, out)?;
            }
            Ok(())
        })
    }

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

    #[inline]
    fn decode_single_varint(payload: &[u8]) -> Result<u64, H3Error> {
        decode_varint(payload).ok().filter(|&(_, n)| n == payload.len()).map(|(v, _)| v).ok_or(H3Error::FrameError)
    }

    #[inline]
    fn encode_raw_frame<S: ByteSink + ?Sized>(frame_type: H3FrameType, payload: &[u8], out: &mut S) -> Result<(), H3Error> {
        H3FrameHeader { frame_type, length: payload.len() as u64 }.encode(out)?;
        out.try_extend_from_slice(payload)?;
        Ok(())
    }

    #[inline]
    fn encode_varint_frame<S: ByteSink + ?Sized>(frame_type: H3FrameType, val: u64, out: &mut S) -> Result<(), H3Error> {
        let mut tmp = [0u8; 8];
        let n = encode_varint(val, &mut tmp)?;
        encode_raw_frame(frame_type, &tmp[..n], out)
    }

    #[inline]
    fn encode_varint_prefixed_frame<S: ByteSink + ?Sized>(frame_type: H3FrameType, id: u64, tail: &[u8], out: &mut S) -> Result<(), H3Error> {
        let mut tmp = [0u8; 8];
        let n = encode_varint(id, &mut tmp)?;
        let length = (n as u64).checked_add(tail.len() as u64).ok_or(H3Error::FrameTooLarge)?;
        H3FrameHeader { frame_type, length }.encode(out)?;
        out.try_extend_from_slice(&tmp[..n])?;
        out.try_extend_from_slice(tail)?;
        Ok(())
    }

    /// Parses a single HTTP/3 frame from `buf`, enforcing `max_payload_len` and rejecting reserved H2 frame types.
    #[inline(always)]
    pub fn parse_h3_frame(buf: &[u8], max_payload_len: usize) -> Result<(H3Frame<'_>, usize), H3Error> {
        let (hdr, hdr_len) = H3FrameHeader::decode(buf)?;
        let payload_len = usize::try_from(hdr.length).map_err(|_| H3Error::FrameTooLarge)?;
        bail_if!(payload_len > max_payload_len, H3Error::FrameTooLarge);
        let total = hdr_len.checked_add(payload_len).ok_or(H3Error::FrameTooLarge)?;
        bail_if!(buf.len() < total, H3Error::Incomplete);
        let payload = &buf[hdr_len..total];
        let frame = match hdr.frame_type {
            H3FrameType::Data => H3Frame::Data { payload },
            H3FrameType::Headers => H3Frame::Headers { encoded_field_section: payload },
            H3FrameType::CancelPush => H3Frame::CancelPush { push_id: decode_single_varint(payload)? },
            H3FrameType::Settings => H3Frame::Settings { payload },
            H3FrameType::PushPromise => {
                let (push_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
                H3Frame::PushPromise { push_id, encoded_field_section: &payload[n..] }
            }
            H3FrameType::GoAway => H3Frame::GoAway { id: decode_single_varint(payload)? },
            H3FrameType::MaxPushId => H3Frame::MaxPushId { push_id: decode_single_varint(payload)? },
            H3FrameType::PriorityUpdateRequest | H3FrameType::PriorityUpdatePush => {
                let (element_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
                let priority_field_value = &payload[n..];
                if hdr.frame_type == H3FrameType::PriorityUpdateRequest {
                    H3Frame::PriorityUpdateRequest { element_id, priority_field_value }
                } else {
                    H3Frame::PriorityUpdatePush { element_id, priority_field_value }
                }
            }
            H3FrameType::Unknown(frame_type) => H3Frame::Unknown { frame_type, payload },
        };
        Ok((frame, total))
    }

    /// Encodes a typed [`H3Frame`] into `out`, returning the number of bytes written.
    pub fn encode_h3_frame<S: ByteSink + ?Sized>(frame: &H3Frame<'_>, out: &mut S) -> Result<usize, H3Error> {
        crate::write_atomic(out, |out| match *frame {
            H3Frame::Data { payload } => encode_raw_frame(H3FrameType::Data, payload, out),
            H3Frame::Headers { encoded_field_section } => encode_raw_frame(H3FrameType::Headers, encoded_field_section, out),
            H3Frame::Settings { payload } => encode_raw_frame(H3FrameType::Settings, payload, out),
            H3Frame::CancelPush { push_id } => encode_varint_frame(H3FrameType::CancelPush, push_id, out),
            H3Frame::GoAway { id } => encode_varint_frame(H3FrameType::GoAway, id, out),
            H3Frame::MaxPushId { push_id } => encode_varint_frame(H3FrameType::MaxPushId, push_id, out),
            H3Frame::PushPromise { push_id, encoded_field_section } => encode_varint_prefixed_frame(H3FrameType::PushPromise, push_id, encoded_field_section, out),
            H3Frame::PriorityUpdateRequest { element_id, priority_field_value } => encode_varint_prefixed_frame(H3FrameType::PriorityUpdateRequest, element_id, priority_field_value, out),
            H3Frame::PriorityUpdatePush { element_id, priority_field_value } => encode_varint_prefixed_frame(H3FrameType::PriorityUpdatePush, element_id, priority_field_value, out),
            H3Frame::Unknown { frame_type, payload } => {
                if H3FrameType::is_reserved_h2(frame_type) {
                    Err(H3Error::FrameUnexpected)
                } else {
                    encode_raw_frame(H3FrameType::Unknown(frame_type), payload, out)
                }
            }
        })
    }

    /// RFC 9218 §4 HTTP Extensible Priority parameters (`u` urgency `0..=7`, `i` incremental delivery).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct H3Priority {
        /// Urgency level (`0` = highest, `7` = lowest, default `3`).
        pub urgency: u8,
        /// Whether response bytes can be processed incrementally (default `false`).
        pub incremental: bool,
    }

    impl Default for H3Priority {
        #[inline]
        fn default() -> Self {
            Self::DEFAULT
        }
    }

    impl H3Priority {
        /// Default RFC 9218 priority (`urgency = 3`, `incremental = false`).
        pub const DEFAULT: Self = Self { urgency: 3, incremental: false };

        /// Creates a validated [`H3Priority`], clamping `urgency` to `0..=7`.
        #[inline]
        pub const fn new(urgency: u8, incremental: bool) -> Self {
            Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental }
        }

        /// Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload).
        ///
        /// Unknown dictionary members and parameters are ignored per RFC 9218 §4; out-of-range urgency
        /// values or malformed syntax leave the corresponding parameter at its default (or return `None`
        /// only if the field contains non-ASCII control characters).
        pub fn parse(input: &[u8]) -> Option<Self> {
            if input.iter().any(|&b| b < 0x20 && b != b'\t' || b == 0x7f) {
                return None;
            }
            let mut out = Self::DEFAULT;
            for part in input.split(|&b| b == b',') {
                let item = part.trim_ascii();
                if item.is_empty() {
                    continue;
                }
                let bare = item.split(|&b| b == b';').next().unwrap_or(item).trim_ascii();
                if let Some(eq) = bare.iter().position(|&b| b == b'=') {
                    let (k, v) = (bare[..eq].trim_ascii(), bare[eq + 1..].trim_ascii());
                    if k == b"u" && v.len() == 1 && (b'0'..=b'7').contains(&v[0]) {
                        out.urgency = v[0] - b'0';
                    } else if k == b"i" {
                        if v == b"?1" {
                            out.incremental = true;
                        } else if v == b"?0" {
                            out.incremental = false;
                        }
                    }
                } else if bare == b"i" {
                    out.incremental = true;
                }
            }
            Some(out)
        }

        /// Serializes this [`H3Priority`] into RFC 9218 Structured Fields Dictionary wire bytes in `out`.
        pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, H3Error> {
            let u = self.urgency.min(7);
            crate::write_atomic(out, |out| {
                if u != Self::DEFAULT.urgency {
                    out.try_extend_from_slice(&[b'u', b'=', b'0' + u])?;
                    if self.incremental {
                        out.try_extend_from_slice(b", i")?;
                    }
                } else if self.incremental {
                    out.try_push(b'i')?;
                }
                Ok(())
            })
        }
    }

    define_varint_enum! {
        /// RFC 9114 §6.2 / RFC 9204 §4.2 HTTP/3 unidirectional stream types.
        pub enum UniStreamType {
            Control = 0x00, "`0x00`: Control stream."; Push = 0x01, "`0x01`: Push stream.";
            QpackEncoder = 0x02, "`0x02`: QPACK encoder stream."; QpackDecoder = 0x03, "`0x03`: QPACK decoder stream.";
        }
    }

    impl UniStreamType {
        /// Returns `true` if this stream type is critical (`Control`, `QpackEncoder`, `QpackDecoder`).
        #[inline]
        pub const fn is_critical(self) -> bool {
            matches!(self, Self::Control | Self::QpackEncoder | Self::QpackDecoder)
        }
        /// Decodes a unidirectional stream type VarInt from `buf`.
        #[inline]
        pub fn decode(buf: &[u8]) -> Result<(Self, usize), H3Error> {
            decode_varint(buf).map(|(raw, n)| (Self::from_u64(raw), n))
        }
        /// Encodes this unidirectional stream type VarInt into `out`.
        #[inline]
        pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, H3Error> {
            encode_varint_vec(self.as_u64(), out)
        }
    }

    /// Decodes an RFC 9297 §2.1 HTTP/3 Datagram (`Quarter Stream ID` VarInt + payload),
    /// returning `(client_bidi_stream_id, payload)`.
    #[inline]
    pub fn decode_h3_datagram(buf: &[u8]) -> Result<(u64, &[u8]), H3Error> {
        let (quarter_id, n) = decode_varint(buf).map_err(|_| H3Error::FrameError)?;
        let stream_id = quarter_id.checked_mul(4).filter(|&s| s <= MAX_VARINT).ok_or(H3Error::IdError)?;
        Ok((stream_id, &buf[n..]))
    }

    /// Encodes an RFC 9297 §2.1 HTTP/3 Datagram (`Quarter Stream ID` VarInt + `payload`) for a
    /// client-initiated bidirectional `stream_id` (`stream_id % 4 == 0`), returning bytes written.
    #[inline]
    pub fn encode_h3_datagram<S: ByteSink + ?Sized>(stream_id: u64, payload: &[u8], out: &mut S) -> Result<usize, H3Error> {
        bail_if!((stream_id & 0x03) != 0 || stream_id > MAX_VARINT, H3Error::IdError);
        crate::write_atomic(out, |out| {
            encode_varint_vec(stream_id >> 2, out)?;
            out.try_extend_from_slice(payload)?;
            Ok(())
        })
    }
}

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

pub use conn::transport;
pub use conn::{H3Config, H3Connection, H3Event, H3Role, PeerSettings};
pub use error::{H3Error, H3ErrorCode, H3ErrorScope, QuicTransportErrorCode};
pub use frame::{decode_h3_datagram, encode_h3_datagram, encode_h3_frame, encode_h3_settings, parse_h3_frame, H3Frame, H3FrameHeader, H3FrameType, H3Priority, H3Setting, H3SettingId, H3SettingsIter, UniStreamType};
pub use huffman::{huffman_decode, huffman_encode, huffman_encoded_len};
pub use marbhttp_header_secure::{ByteSink, SinkOverflow, SliceSink};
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
pub use varint::{decode_varint, decode_varint_minimal, encode_varint, encode_varint_vec, varint_len, MAX_CLIENT_BIDI_STREAM_ID, MAX_VARINT, MAX_VARINT_1B, MAX_VARINT_2B, MAX_VARINT_4B};
