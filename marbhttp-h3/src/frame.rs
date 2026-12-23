//! RFC 9114 §7 HTTP/3 frame codecs, `SETTINGS` iterator, and unidirectional stream types.

use alloc::vec::Vec;

use crate::error::H3Error;
use crate::varint::{decode_varint, encode_varint_vec};

/// RFC 9114 §7.2 HTTP/3 frame types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum H3FrameType {
    /// `0x00`: Request/response payload bytes.
    Data,
    /// `0x01`: QPACK-encoded HTTP header or trailer field section.
    Headers,
    /// `0x03`: Cancels a server push (`push_id`).
    CancelPush,
    /// `0x04`: Connection-level configuration parameters (Control stream only).
    Settings,
    /// `0x05`: Initiates a server push (`push_id` + QPACK field section).
    PushPromise,
    /// `0x07`: Graceful connection shutdown (`stream_id` or `push_id`).
    GoAway,
    /// `0x0d`: Upper bound on server push IDs.
    MaxPushId,
    /// GREASE or unknown extension frame type (RFC 9114 §7.2.8).
    Unknown(u64),
}

impl H3FrameType {
    /// Converts a wire VarInt frame type into [`H3FrameType`], rejecting RFC 9114 §7.2.8
    /// reserved HTTP/2 frame types (`0x02`, `0x06`, `0x08`, `0x09`) with [`H3Error::FrameUnexpected`].
    #[inline]
    pub const fn from_u64(raw: u64) -> Result<Self, H3Error> {
        match raw {
            0x00 => Ok(Self::Data),
            0x01 => Ok(Self::Headers),
            0x02 | 0x06 | 0x08 | 0x09 => Err(H3Error::FrameUnexpected),
            0x03 => Ok(Self::CancelPush),
            0x04 => Ok(Self::Settings),
            0x05 => Ok(Self::PushPromise),
            0x07 => Ok(Self::GoAway),
            0x0d => Ok(Self::MaxPushId),
            other => Ok(Self::Unknown(other)),
        }
    }

    /// Converts this [`H3FrameType`] into its wire VarInt value.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Data => 0x00,
            Self::Headers => 0x01,
            Self::CancelPush => 0x03,
            Self::Settings => 0x04,
            Self::PushPromise => 0x05,
            Self::GoAway => 0x07,
            Self::MaxPushId => 0x0d,
            Self::Unknown(v) => v,
        }
    }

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

/// Decoded RFC 9114 §7.1 HTTP/3 frame header (`Type` + `Length`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H3FrameHeader {
    /// Frame type.
    pub frame_type: H3FrameType,
    /// Payload length in bytes.
    pub length: u64,
}

impl H3FrameHeader {
    /// Decodes an HTTP/3 frame header from `buf`, returning `(H3FrameHeader, bytes_consumed)`.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), H3Error> {
        let (raw_type, n1) = decode_varint(buf)?;
        let frame_type = H3FrameType::from_u64(raw_type)?;
        let (length, n2) = decode_varint(&buf[n1..])?;
        Ok((Self { frame_type, length }, n1 + n2))
    }

    /// Encodes this frame header into `out`, returning the number of bytes written.
    #[inline]
    pub fn encode(self, out: &mut Vec<u8>) -> Result<usize, H3Error> {
        let n1 = encode_varint_vec(self.frame_type.as_u64(), out)?;
        let n2 = encode_varint_vec(self.length, out)?;
        Ok(n1 + n2)
    }
}

/// RFC 9114 §7.2.4.1 / RFC 9204 §5 HTTP/3 `SETTINGS` parameter identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum H3SettingId {
    /// `0x01`: `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
    QpackMaxTableCapacity,
    /// `0x06`: `SETTINGS_MAX_FIELD_SECTION_SIZE`.
    MaxFieldSectionSize,
    /// `0x07`: `SETTINGS_QPACK_BLOCKED_STREAMS`.
    QpackBlockedStreams,
    /// Unknown or GREASE extension setting identifier.
    Unknown(u64),
}

impl H3SettingId {
    /// Converts a raw VarInt setting ID into [`H3SettingId`], rejecting RFC 9114 §7.2.4.1
    /// reserved HTTP/2 setting IDs (`0x02`, `0x03`, `0x04`, `0x05`) with [`H3Error::SettingsError`].
    #[inline]
    pub const fn from_u64(raw: u64) -> Result<Self, H3Error> {
        match raw {
            0x01 => Ok(Self::QpackMaxTableCapacity),
            0x02..=0x05 => Err(H3Error::SettingsError),
            0x06 => Ok(Self::MaxFieldSectionSize),
            0x07 => Ok(Self::QpackBlockedStreams),
            other => Ok(Self::Unknown(other)),
        }
    }

    /// Converts this [`H3SettingId`] into its wire VarInt value.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::QpackMaxTableCapacity => 0x01,
            Self::MaxFieldSectionSize => 0x06,
            Self::QpackBlockedStreams => 0x07,
            Self::Unknown(v) => v,
        }
    }
}

/// A single HTTP/3 `SETTINGS` identifier/value pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H3Setting {
    /// Setting identifier.
    pub id: H3SettingId,
    /// Setting value.
    pub value: u64,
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
}

impl Iterator for H3SettingsIter<'_> {
    type Item = Result<H3Setting, H3Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        let (raw_id, n1) = match decode_varint(self.buf) {
            Ok(v) => v,
            Err(_) => {
                self.buf = &[];
                return Some(Err(H3Error::FrameError));
            }
        };
        let id = match H3SettingId::from_u64(raw_id) {
            Ok(id) => id,
            Err(e) => {
                self.buf = &[];
                return Some(Err(e));
            }
        };
        let (value, n2) = match decode_varint(&self.buf[n1..]) {
            Ok(v) => v,
            Err(_) => {
                self.buf = &[];
                return Some(Err(H3Error::FrameError));
            }
        };
        self.buf = &self.buf[n1 + n2..];
        Some(Ok(H3Setting { id, value }))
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

/// Typed RFC 9114 §7.2 HTTP/3 frame borrowing payload slices directly from input wire bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H3Frame<'a> {
    /// `DATA` (`0x00`) frame.
    Data {
        /// Application payload bytes.
        payload: &'a [u8],
    },
    /// `HEADERS` (`0x01`) frame carrying a QPACK-encoded field section.
    Headers {
        /// Encoded QPACK field section bytes.
        encoded_field_section: &'a [u8],
    },
    /// `CANCEL_PUSH` (`0x03`) frame.
    CancelPush {
        /// Push ID being cancelled.
        push_id: u64,
    },
    /// `SETTINGS` (`0x04`) frame.
    Settings {
        /// Raw VarInt key-value pairs (iterate with [`H3SettingsIter`]).
        payload: &'a [u8],
    },
    /// `PUSH_PROMISE` (`0x05`) frame.
    PushPromise {
        /// Promised push ID.
        push_id: u64,
        /// Encoded QPACK field section bytes.
        encoded_field_section: &'a [u8],
    },
    /// `GOAWAY` (`0x07`) frame.
    GoAway {
        /// Highest stream ID (from server) or push ID (from client).
        id: u64,
    },
    /// `MAX_PUSH_ID` (`0x0d`) frame.
    MaxPushId {
        /// Maximum allowed push ID.
        push_id: u64,
    },
    /// Unknown / GREASE extension frame to be ignored per RFC 9114 §7.2.8.
    Unknown {
        /// Raw frame type identifier.
        frame_type: u64,
        /// Raw payload bytes.
        payload: &'a [u8],
    },
}

/// Parses a single HTTP/3 frame from `buf`, enforcing `max_payload_len` and rejecting
/// reserved HTTP/2 frame types.
///
/// Returns `(H3Frame, total_bytes_consumed)`.
pub fn parse_h3_frame(buf: &[u8], max_payload_len: usize) -> Result<(H3Frame<'_>, usize), H3Error> {
    let (hdr, hdr_len) = H3FrameHeader::decode(buf)?;
    let payload_len = usize::try_from(hdr.length).map_err(|_| H3Error::FrameTooLarge)?;
    if payload_len > max_payload_len {
        return Err(H3Error::FrameTooLarge);
    }
    let total = hdr_len.checked_add(payload_len).ok_or(H3Error::FrameTooLarge)?;
    if buf.len() < total {
        return Err(H3Error::Incomplete);
    }
    let payload = &buf[hdr_len..total];

    let frame = match hdr.frame_type {
        H3FrameType::Data => H3Frame::Data { payload },
        H3FrameType::Headers => H3Frame::Headers { encoded_field_section: payload },
        H3FrameType::CancelPush => {
            let (push_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
            if n != payload.len() {
                return Err(H3Error::FrameError);
            }
            H3Frame::CancelPush { push_id }
        }
        H3FrameType::Settings => H3Frame::Settings { payload },
        H3FrameType::PushPromise => {
            let (push_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
            H3Frame::PushPromise { push_id, encoded_field_section: &payload[n..] }
        }
        H3FrameType::GoAway => {
            let (id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
            if n != payload.len() {
                return Err(H3Error::FrameError);
            }
            H3Frame::GoAway { id }
        }
        H3FrameType::MaxPushId => {
            let (push_id, n) = decode_varint(payload).map_err(|_| H3Error::FrameError)?;
            if n != payload.len() {
                return Err(H3Error::FrameError);
            }
            H3Frame::MaxPushId { push_id }
        }
        H3FrameType::Unknown(frame_type) => H3Frame::Unknown { frame_type, payload },
    };

    Ok((frame, total))
}

/// Encodes a typed [`H3Frame`] into `out`, returning the number of bytes written.
pub fn encode_h3_frame(frame: &H3Frame<'_>, out: &mut Vec<u8>) -> Result<usize, H3Error> {
    let start = out.len();
    match *frame {
        H3Frame::Data { payload } => {
            H3FrameHeader { frame_type: H3FrameType::Data, length: payload.len() as u64 }.encode(out)?;
            out.extend_from_slice(payload);
        }
        H3Frame::Headers { encoded_field_section } => {
            H3FrameHeader { frame_type: H3FrameType::Headers, length: encoded_field_section.len() as u64 }.encode(out)?;
            out.extend_from_slice(encoded_field_section);
        }
        H3Frame::CancelPush { push_id } => {
            let mut tmp = [0u8; 8];
            let n = crate::varint::encode_varint(push_id, &mut tmp)?;
            H3FrameHeader { frame_type: H3FrameType::CancelPush, length: n as u64 }.encode(out)?;
            out.extend_from_slice(&tmp[..n]);
        }
        H3Frame::Settings { payload } => {
            H3FrameHeader { frame_type: H3FrameType::Settings, length: payload.len() as u64 }.encode(out)?;
            out.extend_from_slice(payload);
        }
        H3Frame::PushPromise { push_id, encoded_field_section } => {
            let mut tmp = [0u8; 8];
            let n = crate::varint::encode_varint(push_id, &mut tmp)?;
            let total_len = (n as u64).checked_add(encoded_field_section.len() as u64).ok_or(H3Error::FrameTooLarge)?;
            H3FrameHeader { frame_type: H3FrameType::PushPromise, length: total_len }.encode(out)?;
            out.extend_from_slice(&tmp[..n]);
            out.extend_from_slice(encoded_field_section);
        }
        H3Frame::GoAway { id } => {
            let mut tmp = [0u8; 8];
            let n = crate::varint::encode_varint(id, &mut tmp)?;
            H3FrameHeader { frame_type: H3FrameType::GoAway, length: n as u64 }.encode(out)?;
            out.extend_from_slice(&tmp[..n]);
        }
        H3Frame::MaxPushId { push_id } => {
            let mut tmp = [0u8; 8];
            let n = crate::varint::encode_varint(push_id, &mut tmp)?;
            H3FrameHeader { frame_type: H3FrameType::MaxPushId, length: n as u64 }.encode(out)?;
            out.extend_from_slice(&tmp[..n]);
        }
        H3Frame::Unknown { frame_type, payload } => {
            if H3FrameType::is_reserved_h2(frame_type) {
                return Err(H3Error::FrameUnexpected);
            }
            H3FrameHeader { frame_type: H3FrameType::Unknown(frame_type), length: payload.len() as u64 }.encode(out)?;
            out.extend_from_slice(payload);
        }
    }
    Ok(out.len() - start)
}

/// RFC 9114 §6.2 / RFC 9204 §4.2 HTTP/3 unidirectional stream types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UniStreamType {
    /// `0x00`: Control stream (critical; at most one per peer).
    Control,
    /// `0x01`: Push stream (server-initiated).
    Push,
    /// `0x02`: QPACK encoder stream (critical; at most one per peer).
    QpackEncoder,
    /// `0x03`: QPACK decoder stream (critical; at most one per peer).
    QpackDecoder,
    /// Unknown or GREASE unidirectional stream type (to be ignored).
    Unknown(u64),
}

impl UniStreamType {
    /// Converts a raw VarInt unidirectional stream type into [`UniStreamType`].
    #[inline]
    pub const fn from_u64(raw: u64) -> Self {
        match raw {
            0x00 => Self::Control,
            0x01 => Self::Push,
            0x02 => Self::QpackEncoder,
            0x03 => Self::QpackDecoder,
            other => Self::Unknown(other),
        }
    }

    /// Converts this [`UniStreamType`] into its wire VarInt value.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Control => 0x00,
            Self::Push => 0x01,
            Self::QpackEncoder => 0x02,
            Self::QpackDecoder => 0x03,
            Self::Unknown(v) => v,
        }
    }

    /// Returns `true` if this stream type is a critical stream (`Control`, `QpackEncoder`, `QpackDecoder`).
    #[inline]
    pub const fn is_critical(self) -> bool {
        matches!(self, Self::Control | Self::QpackEncoder | Self::QpackDecoder)
    }

    /// Decodes a unidirectional stream type VarInt from `buf`.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), H3Error> {
        let (raw, n) = decode_varint(buf)?;
        Ok((Self::from_u64(raw), n))
    }

    /// Encodes this unidirectional stream type VarInt into `out`.
    #[inline]
    pub fn encode(self, out: &mut Vec<u8>) -> Result<usize, H3Error> {
        encode_varint_vec(self.as_u64(), out)
    }
}
