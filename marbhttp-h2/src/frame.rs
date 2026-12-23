//! RFC 9113 HTTP/2 connection preface and zero-copy frame parser/encoder.

use alloc::vec::Vec;

use crate::error::{ErrorCode, H2Error};

/// RFC 9113 §3.4 client connection preface (24 bytes).
pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Length of an HTTP/2 frame header in bytes.
pub const FRAME_HEADER_LEN: usize = 9;

/// Minimum allowed `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 §6.5.2).
pub const MIN_MAX_FRAME_SIZE: u32 = 16_384;

/// Maximum allowed `SETTINGS_MAX_FRAME_SIZE` (`2^24 - 1`, RFC 9113 §6.5.2).
pub const MAX_MAX_FRAME_SIZE: u32 = 16_777_215;

/// Maximum allowed HTTP/2 flow-control window size (`2^31 - 1`).
pub const MAX_WINDOW_SIZE: u32 = 0x7FFF_FFFF;

/// Default initial flow-control window size (RFC 9113 §6.5.2).
pub const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535;

/// Bitmask for the 31-bit stream identifier (clears the reserved R-bit).
const STREAM_ID_MASK: u32 = 0x7FFF_FFFF;

/// Verifies the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface.
///
/// Returns `Ok(24)` when the full preface matches, `Err(H2Error::Incomplete)` if
/// fewer than 24 bytes are available and the available prefix matches, or
/// `Err(H2Error::InvalidPreface)` on mismatch.
#[inline]
pub fn verify_preface(buf: &[u8]) -> Result<usize, H2Error> {
    if buf.len() >= CLIENT_PREFACE.len() {
        if &buf[..CLIENT_PREFACE.len()] == CLIENT_PREFACE {
            Ok(CLIENT_PREFACE.len())
        } else {
            Err(H2Error::InvalidPreface)
        }
    } else if CLIENT_PREFACE.starts_with(buf) {
        Err(H2Error::Incomplete)
    } else {
        Err(H2Error::InvalidPreface)
    }
}

/// HTTP/2 frame type identifiers (RFC 9113 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// `0x0`: `DATA` frame.
    Data,
    /// `0x1`: `HEADERS` frame.
    Headers,
    /// `0x2`: `PRIORITY` frame.
    Priority,
    /// `0x3`: `RST_STREAM` frame.
    RstStream,
    /// `0x4`: `SETTINGS` frame.
    Settings,
    /// `0x5`: `PUSH_PROMISE` frame.
    PushPromise,
    /// `0x6`: `PING` frame.
    Ping,
    /// `0x7`: `GOAWAY` frame.
    GoAway,
    /// `0x8`: `WINDOW_UPDATE` frame.
    WindowUpdate,
    /// `0x9`: `CONTINUATION` frame.
    Continuation,
    /// Unknown extension frame type.
    Unknown(u8),
}

impl FrameType {
    /// Converts a raw frame type byte into a [`FrameType`].
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x0 => Self::Data,
            0x1 => Self::Headers,
            0x2 => Self::Priority,
            0x3 => Self::RstStream,
            0x4 => Self::Settings,
            0x5 => Self::PushPromise,
            0x6 => Self::Ping,
            0x7 => Self::GoAway,
            0x8 => Self::WindowUpdate,
            0x9 => Self::Continuation,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw wire byte for this frame type.
    #[inline(always)]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Data => 0x0,
            Self::Headers => 0x1,
            Self::Priority => 0x2,
            Self::RstStream => 0x3,
            Self::Settings => 0x4,
            Self::PushPromise => 0x5,
            Self::Ping => 0x6,
            Self::GoAway => 0x7,
            Self::WindowUpdate => 0x8,
            Self::Continuation => 0x9,
            Self::Unknown(v) => v,
        }
    }
}

/// Standard HTTP/2 frame flag bitmasks (RFC 9113 §6).
pub struct FrameFlags;

impl FrameFlags {
    /// `0x01`: `END_STREAM` on `DATA` and `HEADERS`.
    pub const END_STREAM: u8 = 0x01;
    /// `0x01`: `ACK` on `SETTINGS` and `PING`.
    pub const ACK: u8 = 0x01;
    /// `0x04`: `END_HEADERS` on `HEADERS`, `PUSH_PROMISE`, and `CONTINUATION`.
    pub const END_HEADERS: u8 = 0x04;
    /// `0x08`: `PADDED` on `DATA`, `HEADERS`, and `PUSH_PROMISE`.
    pub const PADDED: u8 = 0x08;
    /// `0x20`: `PRIORITY` on `HEADERS`.
    pub const PRIORITY: u8 = 0x20;
}

/// Decoded 9-byte HTTP/2 frame header (RFC 9113 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// 24-bit payload length (`0..=16_777_215`).
    pub length: u32,
    /// Frame type.
    pub frame_type: FrameType,
    /// Raw 8-bit frame flags.
    pub flags: u8,
    /// 31-bit stream identifier (reserved MSB masked out).
    pub stream_id: u32,
}

impl FrameHeader {
    /// Decodes a 9-byte HTTP/2 frame header from the start of `buf`.
    #[inline(always)]
    pub fn decode(buf: &[u8]) -> Result<Self, H2Error> {
        let Some(hdr) = buf.get(..FRAME_HEADER_LEN) else {
            return Err(H2Error::Incomplete);
        };
        let length = ((hdr[0] as u32) << 16) | ((hdr[1] as u32) << 8) | (hdr[2] as u32);
        let frame_type = FrameType::from_u8(hdr[3]);
        let flags = hdr[4];
        let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & STREAM_ID_MASK;
        Ok(Self { length, frame_type, flags, stream_id })
    }

    /// Encodes this 9-byte frame header into `dst`.
    #[inline(always)]
    pub fn encode(&self, dst: &mut [u8; FRAME_HEADER_LEN]) -> Result<(), H2Error> {
        if self.length > MAX_MAX_FRAME_SIZE {
            return Err(H2Error::FrameSizeError);
        }
        if self.stream_id > STREAM_ID_MASK {
            return Err(H2Error::InvalidStreamId);
        }
        dst[0] = (self.length >> 16) as u8;
        dst[1] = (self.length >> 8) as u8;
        dst[2] = self.length as u8;
        dst[3] = self.frame_type.as_u8();
        dst[4] = self.flags;
        let sid = self.stream_id.to_be_bytes();
        dst[5] = sid[0];
        dst[6] = sid[1];
        dst[7] = sid[2];
        dst[8] = sid[3];
        Ok(())
    }

    /// Appends the encoded 9-byte frame header to `out`.
    #[inline]
    pub fn encode_to_vec(&self, out: &mut Vec<u8>) -> Result<(), H2Error> {
        let mut buf = [0u8; FRAME_HEADER_LEN];
        self.encode(&mut buf)?;
        out.extend_from_slice(&buf);
        Ok(())
    }

    /// Returns `true` if the `END_STREAM` flag is set.
    #[inline(always)]
    pub const fn is_end_stream(&self) -> bool {
        (self.flags & FrameFlags::END_STREAM) != 0
    }

    /// Returns `true` if the `ACK` flag is set.
    #[inline(always)]
    pub const fn is_ack(&self) -> bool {
        (self.flags & FrameFlags::ACK) != 0
    }

    /// Returns `true` if the `END_HEADERS` flag is set.
    #[inline(always)]
    pub const fn is_end_headers(&self) -> bool {
        (self.flags & FrameFlags::END_HEADERS) != 0
    }

    /// Returns `true` if the `PADDED` flag is set.
    #[inline(always)]
    pub const fn is_padded(&self) -> bool {
        (self.flags & FrameFlags::PADDED) != 0
    }

    /// Returns `true` if the `PRIORITY` flag is set.
    #[inline(always)]
    pub const fn is_priority(&self) -> bool {
        (self.flags & FrameFlags::PRIORITY) != 0
    }
}

/// Stream priority fields carried by `PRIORITY` and `HEADERS` frames (RFC 9113 §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrioritySpec {
    /// Exclusive stream dependency flag.
    pub exclusive: bool,
    /// 31-bit stream dependency identifier.
    pub dependency: u32,
    /// Raw weight byte (RFC 9113 weight is `weight + 1`, in `1..=256`).
    pub weight: u8,
}

impl PrioritySpec {
    #[inline]
    fn decode(buf: &[u8]) -> Result<Self, H2Error> {
        if buf.len() < 5 {
            return Err(H2Error::FrameSizeError);
        }
        let raw = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        Ok(Self { exclusive: (raw & 0x8000_0000) != 0, dependency: raw & STREAM_ID_MASK, weight: buf[4] })
    }

    #[inline]
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), H2Error> {
        if self.dependency > STREAM_ID_MASK {
            return Err(H2Error::InvalidStreamId);
        }
        let raw = self.dependency | if self.exclusive { 0x8000_0000 } else { 0 };
        out.extend_from_slice(&raw.to_be_bytes());
        out.push(self.weight);
        Ok(())
    }
}

/// HTTP/2 `SETTINGS` parameter identifiers (RFC 9113 §6.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SettingId {
    /// `0x1`: `SETTINGS_HEADER_TABLE_SIZE`.
    HeaderTableSize,
    /// `0x2`: `SETTINGS_ENABLE_PUSH`.
    EnablePush,
    /// `0x3`: `SETTINGS_MAX_CONCURRENT_STREAMS`.
    MaxConcurrentStreams,
    /// `0x4`: `SETTINGS_INITIAL_WINDOW_SIZE`.
    InitialWindowSize,
    /// `0x5`: `SETTINGS_MAX_FRAME_SIZE`.
    MaxFrameSize,
    /// `0x6`: `SETTINGS_MAX_HEADER_LIST_SIZE`.
    MaxHeaderListSize,
    /// Unknown extension setting identifier (must be ignored per RFC 9113 §6.5.2).
    Unknown(u16),
}

impl SettingId {
    /// Converts a 16-bit wire identifier into a [`SettingId`].
    #[inline]
    pub const fn from_u16(id: u16) -> Self {
        match id {
            0x1 => Self::HeaderTableSize,
            0x2 => Self::EnablePush,
            0x3 => Self::MaxConcurrentStreams,
            0x4 => Self::InitialWindowSize,
            0x5 => Self::MaxFrameSize,
            0x6 => Self::MaxHeaderListSize,
            other => Self::Unknown(other),
        }
    }

    /// Returns the 16-bit wire identifier.
    #[inline]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::HeaderTableSize => 0x1,
            Self::EnablePush => 0x2,
            Self::MaxConcurrentStreams => 0x3,
            Self::InitialWindowSize => 0x4,
            Self::MaxFrameSize => 0x5,
            Self::MaxHeaderListSize => 0x6,
            Self::Unknown(id) => id,
        }
    }
}

/// A single decoded `SETTINGS` key-value pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setting {
    /// Setting parameter identifier.
    pub id: SettingId,
    /// 32-bit setting value.
    pub value: u32,
}

impl Setting {
    /// Validates this setting's value according to RFC 9113 §6.5.2.
    #[inline]
    pub const fn validate(&self) -> Result<(), H2Error> {
        match self.id {
            SettingId::EnablePush if self.value > 1 => Err(H2Error::ProtocolError),
            SettingId::InitialWindowSize if self.value > MAX_WINDOW_SIZE => Err(H2Error::FlowControlError),
            SettingId::MaxFrameSize if self.value < MIN_MAX_FRAME_SIZE || self.value > MAX_MAX_FRAME_SIZE => Err(H2Error::ProtocolError),
            _ => Ok(()),
        }
    }
}

/// Zero-copy iterator over validated 6-byte entries in a `SETTINGS` frame payload.
#[derive(Clone, Copy, Debug)]
pub struct SettingsIter<'a> {
    payload: &'a [u8],
}

impl<'a> SettingsIter<'a> {
    /// Creates an iterator over a validated `SETTINGS` payload (length must be a multiple of 6).
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { payload }
    }
}

impl Iterator for SettingsIter<'_> {
    type Item = Result<Setting, H2Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.payload.len() < 6 {
            return None;
        }
        let id = SettingId::from_u16(u16::from_be_bytes([self.payload[0], self.payload[1]]));
        let value = u32::from_be_bytes([self.payload[2], self.payload[3], self.payload[4], self.payload[5]]);
        self.payload = &self.payload[6..];
        let setting = Setting { id, value };
        Some(setting.validate().map(|()| setting))
    }
}

/// Zero-copy typed representation of an HTTP/2 frame (RFC 9113 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// `DATA` frame (`0x0`).
    Data {
        /// Non-zero stream identifier.
        stream_id: u32,
        /// `END_STREAM` flag.
        end_stream: bool,
        /// Application payload bytes (with padding stripped).
        data: &'a [u8],
        /// Padding length byte (0 when unpadded).
        pad_len: u8,
    },
    /// `HEADERS` frame (`0x1`).
    Headers {
        /// Non-zero stream identifier.
        stream_id: u32,
        /// `END_STREAM` flag.
        end_stream: bool,
        /// `END_HEADERS` flag.
        end_headers: bool,
        /// Optional stream priority specification.
        priority: Option<PrioritySpec>,
        /// Field block fragment (HPACK-encoded, padding stripped).
        header_block: &'a [u8],
        /// Padding length byte (0 when unpadded).
        pad_len: u8,
    },
    /// `PRIORITY` frame (`0x2`).
    Priority {
        /// Non-zero stream identifier.
        stream_id: u32,
        /// Stream priority specification.
        priority: PrioritySpec,
    },
    /// `RST_STREAM` frame (`0x3`).
    RstStream {
        /// Non-zero stream identifier.
        stream_id: u32,
        /// Termination error code.
        error_code: ErrorCode,
    },
    /// `SETTINGS` frame (`0x4`).
    Settings {
        /// `ACK` flag.
        ack: bool,
        /// Raw payload bytes (empty when `ack` is true; multiple of 6 bytes otherwise).
        payload: &'a [u8],
    },
    /// `PUSH_PROMISE` frame (`0x5`).
    PushPromise {
        /// Non-zero associated stream identifier.
        stream_id: u32,
        /// `END_HEADERS` flag.
        end_headers: bool,
        /// Non-zero promised stream identifier.
        promised_stream_id: u32,
        /// Field block fragment (HPACK-encoded, padding stripped).
        header_block: &'a [u8],
        /// Padding length byte (0 when unpadded).
        pad_len: u8,
    },
    /// `PING` frame (`0x6`).
    Ping {
        /// `ACK` flag.
        ack: bool,
        /// 8-byte opaque payload.
        opaque_data: [u8; 8],
    },
    /// `GOAWAY` frame (`0x7`).
    GoAway {
        /// Highest stream identifier the sender might have processed.
        last_stream_id: u32,
        /// Shutdown error code.
        error_code: ErrorCode,
        /// Optional opaque debug data.
        debug_data: &'a [u8],
    },
    /// `WINDOW_UPDATE` frame (`0x8`).
    WindowUpdate {
        /// Stream identifier (`0` for connection-level window).
        stream_id: u32,
        /// Non-zero 31-bit window size increment (`1..=2^31 - 1`).
        increment: u32,
    },
    /// `CONTINUATION` frame (`0x9`).
    Continuation {
        /// Non-zero stream identifier.
        stream_id: u32,
        /// `END_HEADERS` flag.
        end_headers: bool,
        /// Field block fragment (HPACK-encoded).
        header_block: &'a [u8],
    },
    /// Unknown extension frame (ignored per RFC 9113 §4.1).
    Unknown {
        /// Raw decoded frame header.
        header: FrameHeader,
        /// Raw frame payload slice.
        payload: &'a [u8],
    },
}

/// Strips optional `PADDED` prefix and suffix from `payload`, returning `(inner, pad_len)`.
#[inline]
fn strip_padding(payload: &[u8], padded: bool) -> Result<(&[u8], u8), H2Error> {
    if !padded {
        return Ok((payload, 0));
    }
    let Some((&pad_len, rest)) = payload.split_first() else {
        return Err(H2Error::InvalidPadding);
    };
    let pad = pad_len as usize;
    if pad >= payload.len() {
        return Err(H2Error::InvalidPadding);
    }
    Ok((&rest[..rest.len() - pad], pad_len))
}

/// Parses a single HTTP/2 frame from `buf`, enforcing `max_frame_size` and RFC 9113 framing rules.
///
/// Returns `(Frame, total_consumed_bytes)` on success.
pub fn parse_frame(buf: &[u8], max_frame_size: u32) -> Result<(Frame<'_>, usize), H2Error> {
    let header = FrameHeader::decode(buf)?;
    if header.length > max_frame_size {
        return Err(H2Error::FrameSizeError);
    }
    let total = FRAME_HEADER_LEN + header.length as usize;
    let Some(payload) = buf.get(FRAME_HEADER_LEN..total) else {
        return Err(H2Error::Incomplete);
    };

    let frame = match header.frame_type {
        FrameType::Data => {
            if header.stream_id == 0 {
                return Err(H2Error::InvalidStreamId);
            }
            let (data, pad_len) = strip_padding(payload, header.is_padded())?;
            Frame::Data { stream_id: header.stream_id, end_stream: header.is_end_stream(), data, pad_len }
        }
        FrameType::Headers => {
            if header.stream_id == 0 {
                return Err(H2Error::InvalidStreamId);
            }
            let (mut body, pad_len) = strip_padding(payload, header.is_padded())?;
            let priority = if header.is_priority() {
                if body.len() < 5 {
                    return Err(H2Error::FrameSizeError);
                }
                let p = PrioritySpec::decode(body)?;
                if p.dependency == header.stream_id {
                    return Err(H2Error::ProtocolError);
                }
                body = &body[5..];
                Some(p)
            } else {
                None
            };
            Frame::Headers { stream_id: header.stream_id, end_stream: header.is_end_stream(), end_headers: header.is_end_headers(), priority, header_block: body, pad_len }
        }
        FrameType::Priority => {
            if header.stream_id == 0 {
                return Err(H2Error::InvalidStreamId);
            }
            if payload.len() != 5 {
                return Err(H2Error::FrameSizeError);
            }
            let priority = PrioritySpec::decode(payload)?;
            if priority.dependency == header.stream_id {
                return Err(H2Error::ProtocolError);
            }
            Frame::Priority { stream_id: header.stream_id, priority }
        }
        FrameType::RstStream => {
            if header.stream_id == 0 {
                return Err(H2Error::InvalidStreamId);
            }
            if payload.len() != 4 {
                return Err(H2Error::FrameSizeError);
            }
            let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            Frame::RstStream { stream_id: header.stream_id, error_code: ErrorCode::from_u32(code) }
        }
        FrameType::Settings => {
            if header.stream_id != 0 {
                return Err(H2Error::InvalidStreamId);
            }
            let ack = header.is_ack();
            if ack && !payload.is_empty() {
                return Err(H2Error::FrameSizeError);
            }
            if !ack && payload.len() % 6 != 0 {
                return Err(H2Error::FrameSizeError);
            }
            for entry in SettingsIter::new(payload) {
                entry?;
            }
            Frame::Settings { ack, payload }
        }
        FrameType::PushPromise => {
            if header.stream_id == 0 {
                return Err(H2Error::InvalidStreamId);
            }
            let (body, pad_len) = strip_padding(payload, header.is_padded())?;
            if body.len() < 4 {
                return Err(H2Error::FrameSizeError);
            }
            let promised_stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) & STREAM_ID_MASK;
            if promised_stream_id == 0 {
                return Err(H2Error::InvalidStreamId);
            }
            Frame::PushPromise { stream_id: header.stream_id, end_headers: header.is_end_headers(), promised_stream_id, header_block: &body[4..], pad_len }
        }
        FrameType::Ping => {
            if header.stream_id != 0 {
                return Err(H2Error::InvalidStreamId);
            }
            if payload.len() != 8 {
                return Err(H2Error::FrameSizeError);
            }
            let mut opaque_data = [0u8; 8];
            opaque_data.copy_from_slice(payload);
            Frame::Ping { ack: header.is_ack(), opaque_data }
        }
        FrameType::GoAway => {
            if header.stream_id != 0 {
                return Err(H2Error::InvalidStreamId);
            }
            if payload.len() < 8 {
                return Err(H2Error::FrameSizeError);
            }
            let last_stream_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & STREAM_ID_MASK;
            let error_code = ErrorCode::from_u32(u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]));
            Frame::GoAway { last_stream_id, error_code, debug_data: &payload[8..] }
        }
        FrameType::WindowUpdate => {
            if payload.len() != 4 {
                return Err(H2Error::FrameSizeError);
            }
            let increment = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & STREAM_ID_MASK;
            if increment == 0 {
                return Err(H2Error::WindowOverflow);
            }
            Frame::WindowUpdate { stream_id: header.stream_id, increment }
        }
        FrameType::Continuation => {
            if header.stream_id == 0 {
                return Err(H2Error::InvalidStreamId);
            }
            Frame::Continuation { stream_id: header.stream_id, end_headers: header.is_end_headers(), header_block: payload }
        }
        FrameType::Unknown(_) => Frame::Unknown { header, payload },
    };

    Ok((frame, total))
}

/// Encodes a [`Frame`] onto `out`, returning the number of bytes written.
pub fn encode_frame(frame: &Frame<'_>, out: &mut Vec<u8>) -> Result<usize, H2Error> {
    let start = out.len();
    match *frame {
        Frame::Data { stream_id, end_stream, data, pad_len } => {
            if stream_id == 0 || stream_id > STREAM_ID_MASK {
                return Err(H2Error::InvalidStreamId);
            }
            let padded = pad_len > 0;
            let len = data.len() + if padded { 1 + pad_len as usize } else { 0 };
            let flags = (if end_stream { FrameFlags::END_STREAM } else { 0 }) | (if padded { FrameFlags::PADDED } else { 0 });
            let hdr = FrameHeader { length: u32::try_from(len).map_err(|_| H2Error::FrameSizeError)?, frame_type: FrameType::Data, flags, stream_id };
            hdr.encode_to_vec(out)?;
            if padded {
                out.push(pad_len);
            }
            out.extend_from_slice(data);
            if padded {
                out.resize(out.len() + pad_len as usize, 0);
            }
        }
        Frame::Headers { stream_id, end_stream, end_headers, priority, header_block, pad_len } => {
            if stream_id == 0 || stream_id > STREAM_ID_MASK {
                return Err(H2Error::InvalidStreamId);
            }
            let padded = pad_len > 0;
            let len = header_block.len() + if padded { 1 + pad_len as usize } else { 0 } + if priority.is_some() { 5 } else { 0 };
            let flags = (if end_stream { FrameFlags::END_STREAM } else { 0 })
                | (if end_headers { FrameFlags::END_HEADERS } else { 0 })
                | (if padded { FrameFlags::PADDED } else { 0 })
                | (if priority.is_some() { FrameFlags::PRIORITY } else { 0 });
            let hdr = FrameHeader { length: u32::try_from(len).map_err(|_| H2Error::FrameSizeError)?, frame_type: FrameType::Headers, flags, stream_id };
            hdr.encode_to_vec(out)?;
            if padded {
                out.push(pad_len);
            }
            if let Some(p) = priority {
                p.encode(out)?;
            }
            out.extend_from_slice(header_block);
            if padded {
                out.resize(out.len() + pad_len as usize, 0);
            }
        }
        Frame::Priority { stream_id, priority } => {
            if stream_id == 0 || stream_id > STREAM_ID_MASK {
                return Err(H2Error::InvalidStreamId);
            }
            let hdr = FrameHeader { length: 5, frame_type: FrameType::Priority, flags: 0, stream_id };
            hdr.encode_to_vec(out)?;
            priority.encode(out)?;
        }
        Frame::RstStream { stream_id, error_code } => {
            if stream_id == 0 || stream_id > STREAM_ID_MASK {
                return Err(H2Error::InvalidStreamId);
            }
            let hdr = FrameHeader { length: 4, frame_type: FrameType::RstStream, flags: 0, stream_id };
            hdr.encode_to_vec(out)?;
            out.extend_from_slice(&error_code.as_u32().to_be_bytes());
        }
        Frame::Settings { ack, payload } => {
            if (ack && !payload.is_empty()) || (!ack && payload.len() % 6 != 0) {
                return Err(H2Error::FrameSizeError);
            }
            let hdr = FrameHeader { length: u32::try_from(payload.len()).map_err(|_| H2Error::FrameSizeError)?, frame_type: FrameType::Settings, flags: if ack { FrameFlags::ACK } else { 0 }, stream_id: 0 };
            hdr.encode_to_vec(out)?;
            out.extend_from_slice(payload);
        }
        Frame::PushPromise { stream_id, end_headers, promised_stream_id, header_block, pad_len } => {
            if stream_id == 0 || stream_id > STREAM_ID_MASK || promised_stream_id == 0 || promised_stream_id > STREAM_ID_MASK {
                return Err(H2Error::InvalidStreamId);
            }
            let padded = pad_len > 0;
            let len = 4 + header_block.len() + if padded { 1 + pad_len as usize } else { 0 };
            let flags = (if end_headers { FrameFlags::END_HEADERS } else { 0 }) | (if padded { FrameFlags::PADDED } else { 0 });
            let hdr = FrameHeader { length: u32::try_from(len).map_err(|_| H2Error::FrameSizeError)?, frame_type: FrameType::PushPromise, flags, stream_id };
            hdr.encode_to_vec(out)?;
            if padded {
                out.push(pad_len);
            }
            out.extend_from_slice(&promised_stream_id.to_be_bytes());
            out.extend_from_slice(header_block);
            if padded {
                out.resize(out.len() + pad_len as usize, 0);
            }
        }
        Frame::Ping { ack, opaque_data } => {
            let hdr = FrameHeader { length: 8, frame_type: FrameType::Ping, flags: if ack { FrameFlags::ACK } else { 0 }, stream_id: 0 };
            hdr.encode_to_vec(out)?;
            out.extend_from_slice(&opaque_data);
        }
        Frame::GoAway { last_stream_id, error_code, debug_data } => {
            if last_stream_id > STREAM_ID_MASK {
                return Err(H2Error::InvalidStreamId);
            }
            let len = 8 + debug_data.len();
            let hdr = FrameHeader { length: u32::try_from(len).map_err(|_| H2Error::FrameSizeError)?, frame_type: FrameType::GoAway, flags: 0, stream_id: 0 };
            hdr.encode_to_vec(out)?;
            out.extend_from_slice(&last_stream_id.to_be_bytes());
            out.extend_from_slice(&error_code.as_u32().to_be_bytes());
            out.extend_from_slice(debug_data);
        }
        Frame::WindowUpdate { stream_id, increment } => {
            if stream_id > STREAM_ID_MASK {
                return Err(H2Error::InvalidStreamId);
            }
            if increment == 0 || increment > MAX_WINDOW_SIZE {
                return Err(H2Error::WindowOverflow);
            }
            let hdr = FrameHeader { length: 4, frame_type: FrameType::WindowUpdate, flags: 0, stream_id };
            hdr.encode_to_vec(out)?;
            out.extend_from_slice(&increment.to_be_bytes());
        }
        Frame::Continuation { stream_id, end_headers, header_block } => {
            if stream_id == 0 || stream_id > STREAM_ID_MASK {
                return Err(H2Error::InvalidStreamId);
            }
            let hdr = FrameHeader {
                length: u32::try_from(header_block.len()).map_err(|_| H2Error::FrameSizeError)?,
                frame_type: FrameType::Continuation,
                flags: if end_headers { FrameFlags::END_HEADERS } else { 0 },
                stream_id,
            };
            hdr.encode_to_vec(out)?;
            out.extend_from_slice(header_block);
        }
        Frame::Unknown { header, payload } => {
            if header.length as usize != payload.len() {
                return Err(H2Error::FrameSizeError);
            }
            header.encode_to_vec(out)?;
            out.extend_from_slice(payload);
        }
    }
    Ok(out.len() - start)
}

/// Encodes a slice of [`Setting`] parameters into a `SETTINGS` frame on `out`.
pub fn encode_settings(settings: &[Setting], out: &mut Vec<u8>) -> Result<usize, H2Error> {
    for s in settings {
        s.validate()?;
    }
    let payload_len = settings.len() * 6;
    let hdr = FrameHeader { length: u32::try_from(payload_len).map_err(|_| H2Error::FrameSizeError)?, frame_type: FrameType::Settings, flags: 0, stream_id: 0 };
    let start = out.len();
    out.reserve(FRAME_HEADER_LEN + payload_len);
    hdr.encode_to_vec(out)?;
    for s in settings {
        out.extend_from_slice(&s.id.as_u16().to_be_bytes());
        out.extend_from_slice(&s.value.to_be_bytes());
    }
    Ok(out.len() - start)
}
