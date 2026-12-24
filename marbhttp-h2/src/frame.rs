//! RFC 9113 HTTP/2 connection preface, zero-copy frame parser/encoder, and RFC 9218 priority parser.

use marbhttp_header_secure::binary_http::{write_atomic, ExtensiblePriority};
use marbhttp_header_secure::ByteSink;

use crate::error::{ErrorCode, H2Error};

macro_rules! pub_consts { ($($n:ident: $t:ty = $v:expr => $d:literal;)*) => { $(#[doc = $d] pub const $n: $t = $v;)* }; }
macro_rules! flag_if {
    ($c:expr, $f:expr) => {
        if $c {
            $f
        } else {
            0
        }
    };
}
macro_rules! check_sid {
    ($s:expr) => {
        ensure!($s != 0 && $s <= STREAM_ID_MASK, H2Error::InvalidStreamId);
    };
}

pub_consts! {
    CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" => "RFC 9113 §3.4 client connection preface (24 bytes).";
    FRAME_HEADER_LEN: usize = 9 => "Length of an HTTP/2 frame header in bytes.";
    MIN_MAX_FRAME_SIZE: u32 = 16_384 => "Minimum allowed `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 §6.5.2).";
    MAX_MAX_FRAME_SIZE: u32 = 16_777_215 => "Maximum allowed `SETTINGS_MAX_FRAME_SIZE` (`2^24 - 1`, RFC 9113 §6.5.2).";
    MAX_WINDOW_SIZE: u32 = 0x7FFF_FFFF => "Maximum allowed HTTP/2 flow-control window size (`2^31 - 1`).";
    DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535 => "Default initial flow-control window size (RFC 9113 §6.5.2).";
}
const STREAM_ID_MASK: u32 = 0x7FFF_FFFF;
const SID_MASK_NE: u32 = u32::from_be(STREAM_ID_MASK);

compact_items! {
    #[derive(Clone, Copy)] struct RawHeader { length: u32, ty: u8, flags: u8, sid_ne: u32 }
    #[inline(always)] fn decode_raw_header(hdr: &[u8; FRAME_HEADER_LEN]) -> RawHeader {
        let w0 = u32::from_be_bytes(*hdr.first_chunk::<4>().unwrap());
        let sid_ne = u32::from_ne_bytes(*hdr.last_chunk::<4>().unwrap()) & SID_MASK_NE;
        RawHeader { length: w0 >> 8, ty: w0 as u8, flags: hdr[4], sid_ne }
    }
    const SETTING_BOUNDS: [u64; 10] = [
        (u32::MAX as u64) << 32, (u32::MAX as u64) << 32, 1u64 << 32, (u32::MAX as u64) << 32, (MAX_WINDOW_SIZE as u64) << 32,
        (((MAX_MAX_FRAME_SIZE - MIN_MAX_FRAME_SIZE) as u64) << 32) | (MIN_MAX_FRAME_SIZE as u64), (u32::MAX as u64) << 32, (u32::MAX as u64) << 32, 1u64 << 32, 1u64 << 32,
    ];
    #[inline(always)] fn setting_entry_ok(e: &[u8; 6]) -> bool {
        let id = u16::from_be_bytes([e[0], e[1]]) as usize;
        let b = SETTING_BOUNDS[if id < 10 { id } else { 0 }];
        u32::from_be_bytes([e[2], e[3], e[4], e[5]]).wrapping_sub(b as u32) <= (b >> 32) as u32
    }
    #[inline(always)] fn settings_fast_ok(flags: u8, payload: &[u8]) -> bool {
        match payload.len() {
            0 => true,
            6 if (flags & FrameFlags::ACK) == 0 => setting_entry_ok(payload.first_chunk::<6>().unwrap()),
            12 if (flags & FrameFlags::ACK) == 0 => setting_entry_ok(payload.first_chunk::<6>().unwrap()) & setting_entry_ok(payload.last_chunk::<6>().unwrap()),
            _ => false,
        }
    }
    #[inline(always)] const fn be_u32(b: &[u8]) -> u32 { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) }
    /// Verifies the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface.
    #[inline] pub fn verify_preface(buf: &[u8]) -> Result<usize, H2Error> {
        if buf.len() >= CLIENT_PREFACE.len() { ensure!(&buf[..CLIENT_PREFACE.len()] == CLIENT_PREFACE, H2Error::InvalidPreface); Ok(CLIENT_PREFACE.len()) }
        else { ensure!(CLIENT_PREFACE.starts_with(buf), H2Error::InvalidPreface); Err(H2Error::Incomplete) }
    }
    /// Appends the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface to any [`ByteSink`].
    #[inline] pub fn write_client_preface(out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { out.try_extend_from_slice(CLIENT_PREFACE)?; Ok(CLIENT_PREFACE.len()) }
}

macro_rules! wire_enum {
    ($(#[$ed:meta])* pub enum $name:ident ($repr:ty, $from:ident, $as:ident, $udoc:literal) { $($var:ident = $val:literal => $doc:literal;)* }) => {
        $(#[$ed])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name { $(#[doc = $doc] $var,)* #[doc = $udoc] Unknown($repr) }
        impl $name {
            /// Converts a raw wire identifier into this enum.
            #[inline(always)] pub const fn $from(v: $repr) -> Self { match v { $($val => Self::$var,)* other => Self::Unknown(other) } }
            /// Returns the raw wire identifier.
            #[inline(always)] pub const fn $as(self) -> $repr { match self { $(Self::$var => $val,)* Self::Unknown(v) => v } }
        }
    };
}

wire_enum! {
    /// HTTP/2 frame type identifiers (RFC 9113 §6, RFC 9218 §7.1).
    pub enum FrameType(u8, from_u8, as_u8, "Unknown extension frame type.") {
        Data = 0x0 => "`0x0`: `DATA` frame."; Headers = 0x1 => "`0x1`: `HEADERS` frame."; Priority = 0x2 => "`0x2`: `PRIORITY` frame.";
        RstStream = 0x3 => "`0x3`: `RST_STREAM` frame."; Settings = 0x4 => "`0x4`: `SETTINGS` frame."; PushPromise = 0x5 => "`0x5`: `PUSH_PROMISE` frame.";
        Ping = 0x6 => "`0x6`: `PING` frame."; GoAway = 0x7 => "`0x7`: `GOAWAY` frame."; WindowUpdate = 0x8 => "`0x8`: `WINDOW_UPDATE` frame.";
        Continuation = 0x9 => "`0x9`: `CONTINUATION` frame.";
        PriorityUpdate = 0x10 => "`0x10`: `PRIORITY_UPDATE` frame for request streams (RFC 9218).";
        PriorityUpdatePush = 0x11 => "`0x11`: `PRIORITY_UPDATE` frame for push streams (RFC 9218).";
    }
}

/// Standard HTTP/2 frame flag bitmasks (RFC 9113 §6).
pub struct FrameFlags;
impl FrameFlags {
    pub_consts! {
        END_STREAM: u8 = 0x01 => "`0x01`: `END_STREAM` on `DATA` and `HEADERS`.";
        ACK: u8 = 0x01 => "`0x01`: `ACK` on `SETTINGS` and `PING`.";
        END_HEADERS: u8 = 0x04 => "`0x04`: `END_HEADERS` on `HEADERS`, `PUSH_PROMISE`, and `CONTINUATION`.";
        PADDED: u8 = 0x08 => "`0x08`: `PADDED` on `DATA`, `HEADERS`, and `PUSH_PROMISE`.";
        PRIORITY: u8 = 0x20 => "`0x20`: `PRIORITY` on `HEADERS`.";
    }
}

doc_struct! {
    /// Decoded 9-byte HTTP/2 frame header (RFC 9113 §4.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FrameHeader {
        length: u32 => "24-bit payload length (`0..=16_777_215`).";
        frame_type: FrameType => "Frame type.";
        flags: u8 => "Raw 8-bit frame flags.";
        stream_id: u32 => "31-bit stream identifier (reserved MSB masked out).";
    }
}

macro_rules! flag_predicates {
    ($($name:ident => $flag:expr, $doc:literal;)*) => { $(#[doc = $doc] #[inline(always)] pub const fn $name(&self) -> bool { (self.flags & $flag) != 0 })* };
}

impl FrameHeader {
    compact_items! {
        /// Decodes a 9-byte HTTP/2 frame header from the start of `buf`.
        #[inline(always)] pub fn decode(buf: &[u8]) -> Result<Self, H2Error> {
            let raw = decode_raw_header(buf.first_chunk::<FRAME_HEADER_LEN>().ok_or(H2Error::Incomplete)?);
            Ok(Self { length: raw.length, frame_type: FrameType::from_u8(raw.ty), flags: raw.flags, stream_id: u32::from_be(raw.sid_ne) })
        }
        /// Encodes this 9-byte frame header into `dst`.
        #[inline(always)] pub fn encode(&self, dst: &mut [u8; FRAME_HEADER_LEN]) -> Result<(), H2Error> {
            ensure!(self.length <= MAX_MAX_FRAME_SIZE, H2Error::FrameSizeError);
            ensure!(self.stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
            dst[..4].copy_from_slice(&((self.length << 8) | self.frame_type.as_u8() as u32).to_be_bytes());
            dst[4] = self.flags;
            dst[5..9].copy_from_slice(&self.stream_id.to_be_bytes());
            Ok(())
        }
        /// Appends the encoded 9-byte frame header to any [`ByteSink`].
        #[inline] pub fn encode_into(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> { let mut buf = [0u8; FRAME_HEADER_LEN]; self.encode(&mut buf)?; out.try_extend_from_slice(&buf)?; Ok(()) }
        /// Appends the encoded 9-byte frame header to `out` (backwards-compatible alias for [`Self::encode_into`]).
        #[inline] pub fn encode_to_vec(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> { self.encode_into(out) }
    }
    flag_predicates! {
        is_end_stream => FrameFlags::END_STREAM, "Returns `true` if the `END_STREAM` flag is set.";
        is_ack => FrameFlags::ACK, "Returns `true` if the `ACK` flag is set.";
        is_end_headers => FrameFlags::END_HEADERS, "Returns `true` if the `END_HEADERS` flag is set.";
        is_padded => FrameFlags::PADDED, "Returns `true` if the `PADDED` flag is set.";
        is_priority => FrameFlags::PRIORITY, "Returns `true` if the `PRIORITY` flag is set.";
    }
}

doc_struct! {
    /// Stream priority fields carried by `PRIORITY` and `HEADERS` frames (RFC 9113 §6.3).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PrioritySpec {
        exclusive: bool => "Exclusive stream dependency flag.";
        dependency: u32 => "31-bit stream dependency identifier.";
        weight: u8 => "Raw weight byte (RFC 9113 weight is `weight + 1`, in `1..=256`).";
    }
}

doc_struct! {
    /// Parsed RFC 9218 §4 Extensible Priority parameters (`u` urgency and `i` incremental).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct StreamPriority {
        urgency: u8 => "Urgency level in `0..=7` (`0` = highest, default `3`).";
        incremental: bool => "Whether responses can be processed incrementally (default `false`).";
    }
}

impl_default!(StreamPriority => Self { urgency: 3, incremental: false });

compact_items! {
    impl PrioritySpec {
        #[inline] fn decode(buf: &[u8]) -> Result<Self, H2Error> { ensure!(buf.len() >= 5, H2Error::FrameSizeError); let raw = be_u32(buf); Ok(Self { exclusive: (raw & 0x8000_0000) != 0, dependency: raw & STREAM_ID_MASK, weight: buf[4] }) }
        #[inline] fn to_bytes(self) -> Result<[u8; 5], H2Error> { ensure!(self.dependency <= STREAM_ID_MASK, H2Error::InvalidStreamId); let d = (self.dependency | if self.exclusive { 0x8000_0000 } else { 0 }).to_be_bytes(); Ok([d[0], d[1], d[2], d[3], self.weight]) }
    }
    impl From<ExtensiblePriority> for StreamPriority { #[inline] fn from(p: ExtensiblePriority) -> Self { Self { urgency: p.urgency, incremental: p.incremental } } }
    impl From<StreamPriority> for ExtensiblePriority { #[inline] fn from(p: StreamPriority) -> Self { Self { urgency: p.urgency, incremental: p.incremental } } }
    impl StreamPriority {
        /// Parses an RFC 9218 §4 Structured Fields `Priority` field value (e.g. `b"u=1, i"`), returning `None` if the value contains forbidden ASCII control characters.
        #[inline] pub fn try_parse(field_value: &[u8]) -> Option<Self> { ExtensiblePriority::parse(field_value).map(Self::from) }
        /// Parses an RFC 9218 §4 Structured Fields `Priority` field value (e.g. `b"u=1, i"`), ignoring unknown parameters and invalid/out-of-range values per RFC 9218 §4.
        #[inline] pub fn parse(field_value: &[u8]) -> Self { Self::try_parse(field_value).unwrap_or_default() }
        /// Encodes this [`StreamPriority`] as an RFC 9218 §4 Structured Fields value into `out`.
        #[inline] pub fn encode(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { Ok(ExtensiblePriority::from(*self).encode(out)?) }
    }
}

wire_enum! {
    /// HTTP/2 `SETTINGS` parameter identifiers (RFC 9113 §6.5.2, RFC 8441 §3, RFC 9218 §5).
    pub enum SettingId(u16, from_u16, as_u16, "Unknown extension setting identifier (must be ignored per RFC 9113 §6.5.2).") {
        HeaderTableSize = 0x1 => "`0x1`: `SETTINGS_HEADER_TABLE_SIZE`."; EnablePush = 0x2 => "`0x2`: `SETTINGS_ENABLE_PUSH`.";
        MaxConcurrentStreams = 0x3 => "`0x3`: `SETTINGS_MAX_CONCURRENT_STREAMS`."; InitialWindowSize = 0x4 => "`0x4`: `SETTINGS_INITIAL_WINDOW_SIZE`.";
        MaxFrameSize = 0x5 => "`0x5`: `SETTINGS_MAX_FRAME_SIZE`."; MaxHeaderListSize = 0x6 => "`0x6`: `SETTINGS_MAX_HEADER_LIST_SIZE`.";
        EnableConnectProtocol = 0x8 => "`0x8`: `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441).";
        NoRfc7540Priorities = 0x9 => "`0x9`: `SETTINGS_NO_RFC7540_PRIORITIES` (RFC 9218).";
    }
}

doc_struct! {
    /// A single decoded `SETTINGS` key-value pair.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Setting { id: SettingId => "Setting parameter identifier."; value: u32 => "32-bit setting value."; }
}

/// Zero-copy iterator over validated 6-byte entries in a `SETTINGS` frame payload.
#[derive(Clone, Copy, Debug)]
pub struct SettingsIter<'a> {
    payload: &'a [u8],
}

compact_items! {
    impl Setting {
        /// Validates this setting's value according to RFC 9113 §6.5.2, RFC 8441 §3, and RFC 9218 §5.
        #[inline] pub const fn validate(&self) -> Result<(), H2Error> {
            match self.id {
                SettingId::EnablePush | SettingId::EnableConnectProtocol | SettingId::NoRfc7540Priorities if self.value > 1 => Err(H2Error::ProtocolError),
                SettingId::InitialWindowSize if self.value > MAX_WINDOW_SIZE => Err(H2Error::FlowControlError),
                SettingId::MaxFrameSize if self.value < MIN_MAX_FRAME_SIZE || self.value > MAX_MAX_FRAME_SIZE => Err(H2Error::ProtocolError),
                _ => Ok(()),
            }
        }
    }
    impl<'a> SettingsIter<'a> {
        /// Creates an iterator over a validated `SETTINGS` payload (length must be a multiple of 6).
        #[inline] pub const fn new(payload: &'a [u8]) -> Self { Self { payload } }
    }
    impl Iterator for SettingsIter<'_> {
        type Item = Result<Setting, H2Error>;
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            let (c, rest) = self.payload.split_first_chunk::<6>()?;
            self.payload = rest;
            let s = Setting { id: SettingId::from_u16(u16::from_be_bytes([c[0], c[1]])), value: be_u32(&c[2..6]) };
            Some(s.validate().map(|()| s))
        }
    }
}

doc_struct_enum! {
    /// Zero-copy typed representation of an HTTP/2 frame (RFC 9113 §6).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Frame<'a> {
        Data => "`DATA` frame (`0x0`)." { stream_id: u32 => "Non-zero stream identifier.", end_stream: bool => "`END_STREAM` flag.", data: &'a [u8] => "Application payload bytes (with padding stripped).", pad_len: u8 => "Padding length byte (0 when unpadded).", }
        Headers => "`HEADERS` frame (`0x1`)." { stream_id: u32 => "Non-zero stream identifier.", end_stream: bool => "`END_STREAM` flag.", end_headers: bool => "`END_HEADERS` flag.", priority: Option<PrioritySpec> => "Optional stream priority specification.", header_block: &'a [u8] => "Field block fragment (HPACK-encoded, padding stripped).", pad_len: u8 => "Padding length byte (0 when unpadded).", }
        Priority => "`PRIORITY` frame (`0x2`)." { stream_id: u32 => "Non-zero stream identifier.", priority: PrioritySpec => "Stream priority specification.", }
        RstStream => "`RST_STREAM` frame (`0x3`)." { stream_id: u32 => "Non-zero stream identifier.", error_code: ErrorCode => "Termination error code.", }
        Settings => "`SETTINGS` frame (`0x4`)." { ack: bool => "`ACK` flag.", payload: &'a [u8] => "Raw payload bytes (empty when `ack` is true; multiple of 6 bytes otherwise).", }
        PushPromise => "`PUSH_PROMISE` frame (`0x5`)." { stream_id: u32 => "Non-zero associated stream identifier.", end_headers: bool => "`END_HEADERS` flag.", promised_stream_id: u32 => "Non-zero even promised stream identifier.", header_block: &'a [u8] => "Field block fragment (HPACK-encoded, padding stripped).", pad_len: u8 => "Padding length byte (0 when unpadded).", }
        Ping => "`PING` frame (`0x6`)." { ack: bool => "`ACK` flag.", opaque_data: [u8; 8] => "8-byte opaque payload.", }
        GoAway => "`GOAWAY` frame (`0x7`)." { last_stream_id: u32 => "Highest stream identifier the sender might have processed.", error_code: ErrorCode => "Shutdown error code.", debug_data: &'a [u8] => "Optional opaque debug data.", }
        WindowUpdate => "`WINDOW_UPDATE` frame (`0x8`)." { stream_id: u32 => "Stream identifier (`0` for connection-level window).", increment: u32 => "Non-zero 31-bit window size increment (`1..=2^31 - 1`).", }
        Continuation => "`CONTINUATION` frame (`0x9`)." { stream_id: u32 => "Non-zero stream identifier.", end_headers: bool => "`END_HEADERS` flag.", header_block: &'a [u8] => "Field block fragment (HPACK-encoded).", }
        PriorityUpdate => "`PRIORITY_UPDATE` frame (`0x10` request stream, `0x11` push stream, RFC 9218)." { push: bool => "`true` for push-stream (`0x11`), `false` for request-stream (`0x10`).", prioritized_element_id: u32 => "Non-zero 31-bit prioritized stream or push identifier.", priority_field_value: &'a [u8] => "Structured Fields priority value bytes.", }
        Unknown => "Unknown extension frame (ignored per RFC 9113 §4.1)." { header: FrameHeader => "Raw decoded frame header.", payload: &'a [u8] => "Raw frame payload slice.", }
    }
}

compact_items! {
    #[inline] fn strip_padding(payload: &[u8], padded: bool) -> Result<(&[u8], u8), H2Error> {
        if !padded { return Ok((payload, 0)); }
        let (&pad_len, rest) = payload.split_first().ok_or(H2Error::InvalidPadding)?;
        ensure!((pad_len as usize) < payload.len(), H2Error::InvalidPadding);
        Ok((&rest[..rest.len() - pad_len as usize], pad_len))
    }
    /// Parses a single HTTP/2 frame from `buf`, enforcing `max_frame_size` and RFC 9113 / RFC 9218 framing rules.
    #[inline(always)] pub fn parse_frame(buf: &[u8], max_frame_size: u32) -> Result<(Frame<'_>, usize), H2Error> {
        let Some((hdr_bytes, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() else { return Err(H2Error::Incomplete); };
        let raw = decode_raw_header(hdr_bytes);
        let len = raw.length as usize;
        if len > (max_frame_size as usize).min(rest.len()) { return Err(if raw.length > max_frame_size { H2Error::FrameSizeError } else { H2Error::Incomplete }); }
        let (payload, total) = (&rest[..len], FRAME_HEADER_LEN + len);
        match raw.ty {
            0 if (raw.sid_ne != 0) & ((raw.flags & FrameFlags::PADDED) == 0) => {
                return Ok((Frame::Data { stream_id: u32::from_be(raw.sid_ne), end_stream: (raw.flags & FrameFlags::END_STREAM) != 0, data: payload, pad_len: 0 }, total));
            }
            1 if (raw.sid_ne != 0) & ((raw.flags & (FrameFlags::PADDED | FrameFlags::PRIORITY)) == 0) => {
                return Ok((Frame::Headers { stream_id: u32::from_be(raw.sid_ne), end_stream: (raw.flags & FrameFlags::END_STREAM) != 0, end_headers: (raw.flags & FrameFlags::END_HEADERS) != 0, priority: None, header_block: payload, pad_len: 0 }, total));
            }
            0x4 if (raw.sid_ne == 0) && settings_fast_ok(raw.flags, payload) => {
                return Ok((Frame::Settings { ack: (raw.flags & FrameFlags::ACK) != 0, payload }, total));
            }
            0x8 if payload.len() == 4 => {
                let increment = u32::from_be_bytes(*payload.first_chunk::<4>().unwrap()) & STREAM_ID_MASK;
                if increment != 0 { return Ok((Frame::WindowUpdate { stream_id: u32::from_be(raw.sid_ne), increment }, total)); }
            }
            _ => {}
        }
        parse_frame_slow(hdr_bytes, payload).map(|f| (f, total))
    }
    #[cold] #[inline(never)] fn parse_frame_slow<'a>(hdr_bytes: &[u8; FRAME_HEADER_LEN], payload: &'a [u8]) -> Result<Frame<'a>, H2Error> {
        let raw = decode_raw_header(hdr_bytes);
        let (sid, flags) = (u32::from_be(raw.sid_ne), raw.flags);
        match FrameType::from_u8(raw.ty) {
            FrameType::Data => {
                ensure!(sid != 0, H2Error::InvalidStreamId);
                let (data, pad_len) = strip_padding(payload, (flags & FrameFlags::PADDED) != 0)?;
                Ok(Frame::Data { stream_id: sid, end_stream: (flags & FrameFlags::END_STREAM) != 0, data, pad_len })
            }
            FrameType::Headers => {
                ensure!(sid != 0, H2Error::InvalidStreamId);
                let (mut body, pad_len) = strip_padding(payload, (flags & FrameFlags::PADDED) != 0)?;
                let priority = if (flags & FrameFlags::PRIORITY) != 0 {
                    let p = PrioritySpec::decode(body)?;
                    ensure!(p.dependency != sid, H2Error::ProtocolError);
                    body = &body[5..];
                    Some(p)
                } else { None };
                Ok(Frame::Headers { stream_id: sid, end_stream: (flags & FrameFlags::END_STREAM) != 0, end_headers: (flags & FrameFlags::END_HEADERS) != 0, priority, header_block: body, pad_len })
            }
            FrameType::Priority => {
                ensure!(sid != 0, H2Error::InvalidStreamId);
                ensure!(payload.len() == 5, H2Error::FrameSizeError);
                let priority = PrioritySpec::decode(payload)?;
                ensure!(priority.dependency != sid, H2Error::ProtocolError);
                Ok(Frame::Priority { stream_id: sid, priority })
            }
            FrameType::RstStream => {
                ensure!(sid != 0, H2Error::InvalidStreamId);
                ensure!(payload.len() == 4, H2Error::FrameSizeError);
                Ok(Frame::RstStream { stream_id: sid, error_code: ErrorCode::from_u32(be_u32(payload)) })
            }
            FrameType::Settings => {
                ensure!(sid == 0, H2Error::InvalidStreamId);
                let ack = (flags & FrameFlags::ACK) != 0;
                ensure!((ack && payload.is_empty()) || (!ack && payload.len().is_multiple_of(6)), H2Error::FrameSizeError);
                SettingsIter::new(payload).try_for_each(|s| s.map(|_| ()))?;
                Ok(Frame::Settings { ack, payload })
            }
            FrameType::PushPromise => {
                ensure!(sid != 0, H2Error::InvalidStreamId);
                let (body, pad_len) = strip_padding(payload, (flags & FrameFlags::PADDED) != 0)?;
                ensure!(body.len() >= 4, H2Error::FrameSizeError);
                let promised_stream_id = be_u32(body) & STREAM_ID_MASK;
                ensure!(promised_stream_id != 0 && (promised_stream_id & 1) == 0, H2Error::InvalidStreamId);
                Ok(Frame::PushPromise { stream_id: sid, end_headers: (flags & FrameFlags::END_HEADERS) != 0, promised_stream_id, header_block: &body[4..], pad_len })
            }
            FrameType::Ping => {
                ensure!(sid == 0, H2Error::InvalidStreamId);
                let &opaque_data = payload.first_chunk::<8>().filter(|_| payload.len() == 8).ok_or(H2Error::FrameSizeError)?;
                Ok(Frame::Ping { ack: (flags & FrameFlags::ACK) != 0, opaque_data })
            }
            FrameType::GoAway => {
                ensure!(sid == 0, H2Error::InvalidStreamId);
                ensure!(payload.len() >= 8, H2Error::FrameSizeError);
                Ok(Frame::GoAway { last_stream_id: be_u32(payload) & STREAM_ID_MASK, error_code: ErrorCode::from_u32(be_u32(&payload[4..8])), debug_data: &payload[8..] })
            }
            FrameType::WindowUpdate => {
                ensure!(payload.len() == 4, H2Error::FrameSizeError);
                let increment = be_u32(payload) & STREAM_ID_MASK;
                ensure!(increment != 0, if sid == 0 { H2Error::WindowOverflow } else { H2Error::StreamProtocolError });
                Ok(Frame::WindowUpdate { stream_id: sid, increment })
            }
            FrameType::Continuation => { ensure!(sid != 0, H2Error::InvalidStreamId); Ok(Frame::Continuation { stream_id: sid, end_headers: (flags & FrameFlags::END_HEADERS) != 0, header_block: payload }) }
            FrameType::PriorityUpdate | FrameType::PriorityUpdatePush => {
                ensure!(sid == 0, H2Error::InvalidStreamId);
                ensure!(payload.len() >= 4, H2Error::FrameSizeError);
                let (id, push) = (be_u32(payload) & STREAM_ID_MASK, raw.ty == 0x11);
                ensure!(id != 0 && ((id & 1) == 0) == push, H2Error::InvalidStreamId);
                Ok(Frame::PriorityUpdate { push, prioritized_element_id: id, priority_field_value: &payload[4..] })
            }
            FrameType::Unknown(_) => Ok(Frame::Unknown { header: FrameHeader { length: raw.length, frame_type: FrameType::from_u8(raw.ty), flags, stream_id: sid }, payload }),
        }
    }
    #[inline] fn write_hdr(len: usize, frame_type: FrameType, flags: u8, stream_id: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
        FrameHeader { length: u32::try_from(len).map_err(|_| H2Error::FrameSizeError)?, frame_type, flags, stream_id }.encode_into(out)
    }
    #[inline(always)] fn write_small<const N: usize>(frame_type: FrameType, flags: u8, sid: u32, body: &[u8; N], out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
        let mut buf = [0u8; 24];
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        FrameHeader { length: N as u32, frame_type, flags, stream_id: sid }.encode(&mut hdr)?;
        buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + N].copy_from_slice(body);
        out.try_extend_from_slice(&buf[..FRAME_HEADER_LEN + N])?;
        Ok(())
    }
    #[inline] fn write_padded(frame_type: FrameType, flags: u8, sid: u32, prefix: &[u8], body: &[u8], pad_len: u8, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
        let payload_len = prefix.len() + body.len() + if pad_len > 0 { 1 + pad_len as usize } else { 0 };
        out.reserve(FRAME_HEADER_LEN + payload_len);
        write_hdr(payload_len, frame_type, flags | flag_if!(pad_len > 0, FrameFlags::PADDED), sid, out)?;
        if pad_len > 0 { out.try_push(pad_len)?; }
        if !prefix.is_empty() { out.try_extend_from_slice(prefix)?; }
        out.try_extend_from_slice(body)?;
        if pad_len > 0 { out.try_extend_zeros(pad_len as usize)?; }
        Ok(())
    }
    /// Encodes a [`Frame`] onto any [`ByteSink`], returning the number of bytes written.
    pub fn encode_frame(frame: &Frame<'_>, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        write_atomic(out, |out| match *frame {
            Frame::Data { stream_id, end_stream, data, pad_len } => { check_sid!(stream_id); write_padded(FrameType::Data, flag_if!(end_stream, FrameFlags::END_STREAM), stream_id, &[], data, pad_len, out) }
            Frame::Headers { stream_id, end_stream, end_headers, priority, header_block, pad_len } => {
                check_sid!(stream_id);
                let pbuf = match priority { Some(p) => { ensure!(p.dependency != stream_id, H2Error::ProtocolError); Some(p.to_bytes()?) } None => None };
                let flags = flag_if!(end_stream, FrameFlags::END_STREAM) | flag_if!(end_headers, FrameFlags::END_HEADERS) | flag_if!(pbuf.is_some(), FrameFlags::PRIORITY);
                write_padded(FrameType::Headers, flags, stream_id, pbuf.as_ref().map_or(&[][..], |b| &b[..]), header_block, pad_len, out)
            }
            Frame::Priority { stream_id, priority } => { check_sid!(stream_id); ensure!(priority.dependency != stream_id, H2Error::ProtocolError); write_small(FrameType::Priority, 0, stream_id, &priority.to_bytes()?, out) }
            Frame::RstStream { stream_id, error_code } => { check_sid!(stream_id); write_small(FrameType::RstStream, 0, stream_id, &error_code.as_u32().to_be_bytes(), out) }
            Frame::Settings { ack, payload } => { ensure!((ack && payload.is_empty()) || (!ack && payload.len().is_multiple_of(6)), H2Error::FrameSizeError); write_padded(FrameType::Settings, flag_if!(ack, FrameFlags::ACK), 0, &[], payload, 0, out) }
            Frame::PushPromise { stream_id, end_headers, promised_stream_id, header_block, pad_len } => {
                check_sid!(stream_id);
                ensure!(promised_stream_id != 0 && promised_stream_id <= STREAM_ID_MASK && (promised_stream_id & 1) == 0, H2Error::InvalidStreamId);
                write_padded(FrameType::PushPromise, flag_if!(end_headers, FrameFlags::END_HEADERS), stream_id, &promised_stream_id.to_be_bytes(), header_block, pad_len, out)
            }
            Frame::Ping { ack, opaque_data } => write_small(FrameType::Ping, flag_if!(ack, FrameFlags::ACK), 0, &opaque_data, out),
            Frame::GoAway { last_stream_id, error_code, debug_data } => {
                ensure!(last_stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
                let (l, c) = (last_stream_id.to_be_bytes(), error_code.as_u32().to_be_bytes());
                write_padded(FrameType::GoAway, 0, 0, &[l[0], l[1], l[2], l[3], c[0], c[1], c[2], c[3]], debug_data, 0, out)
            }
            Frame::WindowUpdate { stream_id, increment } => {
                ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
                ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
                write_small(FrameType::WindowUpdate, 0, stream_id, &increment.to_be_bytes(), out)
            }
            Frame::Continuation { stream_id, end_headers, header_block } => { check_sid!(stream_id); write_padded(FrameType::Continuation, flag_if!(end_headers, FrameFlags::END_HEADERS), stream_id, &[], header_block, 0, out) }
            Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => {
                ensure!(prioritized_element_id != 0 && prioritized_element_id <= STREAM_ID_MASK && ((prioritized_element_id & 1) == 0) == push, H2Error::InvalidStreamId);
                write_padded(if push { FrameType::PriorityUpdatePush } else { FrameType::PriorityUpdate }, 0, 0, &prioritized_element_id.to_be_bytes(), priority_field_value, 0, out)
            }
            Frame::Unknown { header, payload } => {
                ensure!(header.length as usize == payload.len(), H2Error::FrameSizeError);
                out.reserve(FRAME_HEADER_LEN + payload.len());
                header.encode_into(out)?;
                out.try_extend_from_slice(payload)?;
                Ok(())
            }
        })
    }
    /// Encodes a slice of [`Setting`] parameters into a `SETTINGS` frame on any [`ByteSink`].
    pub fn encode_settings(settings: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        settings.iter().try_for_each(Setting::validate)?;
        let payload_len = settings.len() * 6;
        out.reserve(FRAME_HEADER_LEN + payload_len);
        write_atomic(out, |out| {
            write_hdr(payload_len, FrameType::Settings, 0, 0, out)?;
            for s in settings { let (id, val) = (s.id.as_u16().to_be_bytes(), s.value.to_be_bytes()); out.try_extend_from_slice(&[id[0], id[1], val[0], val[1], val[2], val[3]])?; }
            Ok(())
        })
    }
}
