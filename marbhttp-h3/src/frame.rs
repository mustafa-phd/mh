//! RFC 9114 §7 HTTP/3 frame codecs, `SETTINGS` iterator, and unidirectional stream types.

use alloc::vec::Vec;

use crate::error::H3Error;
use crate::varint::{decode_varint, encode_varint, encode_varint_vec, MAX_VARINT};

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
            let ft = match first {
                0x00 => H3FrameType::Data,
                0x01 => H3FrameType::Headers,
                0x02 | 0x06 | 0x08 | 0x09 => return Err(H3Error::FrameUnexpected),
                0x03 => H3FrameType::CancelPush,
                0x04 => H3FrameType::Settings,
                0x05 => H3FrameType::PushPromise,
                0x07 => H3FrameType::GoAway,
                0x0d => H3FrameType::MaxPushId,
                other => H3FrameType::Unknown(other as u64),
            };
            (ft, 1)
        } else {
            let (raw_type, n) = decode_varint(buf)?;
            (H3FrameType::from_u64(raw_type)?, n)
        };
        let (length, n2) = decode_varint(&buf[n1..])?;
        Ok((Self { frame_type, length }, n1 + n2))
    }

    /// Encodes this frame header into `out`, returning the number of bytes written.
    #[inline(always)]
    pub fn encode(self, out: &mut Vec<u8>) -> Result<usize, H3Error> {
        let mut tmp = [0u8; 16];
        let n1 = encode_varint(self.frame_type.as_u64(), &mut tmp)?;
        let n2 = encode_varint(self.length, &mut tmp[n1..])?;
        out.extend_from_slice(&tmp[..n1 + n2]);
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

/// Encodes a slice of [`H3Setting`] entries into a complete `SETTINGS` HTTP/3 frame in `out`.
pub fn encode_h3_settings(settings: &[H3Setting], out: &mut Vec<u8>) -> Result<usize, H3Error> {
    let mut payload = Vec::with_capacity(settings.len() * 4);
    for s in settings {
        encode_varint_vec(s.id.as_u64(), &mut payload)?;
        encode_varint_vec(s.value, &mut payload)?;
    }
    encode_h3_frame(&H3Frame::Settings { payload: &payload }, out)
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
fn encode_raw_frame(frame_type: H3FrameType, payload: &[u8], out: &mut Vec<u8>) -> Result<(), H3Error> {
    H3FrameHeader { frame_type, length: payload.len() as u64 }.encode(out)?;
    out.extend_from_slice(payload);
    Ok(())
}

#[inline]
fn encode_varint_frame(frame_type: H3FrameType, val: u64, out: &mut Vec<u8>) -> Result<(), H3Error> {
    let mut tmp = [0u8; 8];
    let n = encode_varint(val, &mut tmp)?;
    encode_raw_frame(frame_type, &tmp[..n], out)
}

#[inline]
fn encode_varint_prefixed_frame(frame_type: H3FrameType, id: u64, tail: &[u8], out: &mut Vec<u8>) -> Result<(), H3Error> {
    let mut tmp = [0u8; 8];
    let n = encode_varint(id, &mut tmp)?;
    let length = (n as u64).checked_add(tail.len() as u64).ok_or(H3Error::FrameTooLarge)?;
    H3FrameHeader { frame_type, length }.encode(out)?;
    out.extend_from_slice(&tmp[..n]);
    out.extend_from_slice(tail);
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
pub fn encode_h3_frame(frame: &H3Frame<'_>, out: &mut Vec<u8>) -> Result<usize, H3Error> {
    let start = out.len();
    match *frame {
        H3Frame::Data { payload } => encode_raw_frame(H3FrameType::Data, payload, out)?,
        H3Frame::Headers { encoded_field_section } => encode_raw_frame(H3FrameType::Headers, encoded_field_section, out)?,
        H3Frame::Settings { payload } => encode_raw_frame(H3FrameType::Settings, payload, out)?,
        H3Frame::CancelPush { push_id } => encode_varint_frame(H3FrameType::CancelPush, push_id, out)?,
        H3Frame::GoAway { id } => encode_varint_frame(H3FrameType::GoAway, id, out)?,
        H3Frame::MaxPushId { push_id } => encode_varint_frame(H3FrameType::MaxPushId, push_id, out)?,
        H3Frame::PushPromise { push_id, encoded_field_section } => encode_varint_prefixed_frame(H3FrameType::PushPromise, push_id, encoded_field_section, out)?,
        H3Frame::PriorityUpdateRequest { element_id, priority_field_value } => encode_varint_prefixed_frame(H3FrameType::PriorityUpdateRequest, element_id, priority_field_value, out)?,
        H3Frame::PriorityUpdatePush { element_id, priority_field_value } => encode_varint_prefixed_frame(H3FrameType::PriorityUpdatePush, element_id, priority_field_value, out)?,
        H3Frame::Unknown { frame_type, payload } => {
            bail_if!(H3FrameType::is_reserved_h2(frame_type), H3Error::FrameUnexpected);
            encode_raw_frame(H3FrameType::Unknown(frame_type), payload, out)?;
        }
    }
    Ok(out.len() - start)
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
    pub fn encode(self, out: &mut Vec<u8>) -> Result<usize, H3Error> {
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
pub fn encode_h3_datagram(stream_id: u64, payload: &[u8], out: &mut Vec<u8>) -> Result<usize, H3Error> {
    bail_if!((stream_id & 0x03) != 0 || stream_id > MAX_VARINT, H3Error::IdError);
    let start = out.len();
    encode_varint_vec(stream_id >> 2, out)?;
    out.extend_from_slice(payload);
    Ok(out.len() - start)
}
