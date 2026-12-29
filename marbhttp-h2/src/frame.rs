//! RFC 9113 HTTP/2 connection preface, zero-copy frame parser/encoder, and RFC 9218 priority parser.
//!
//! ```
//! use marbhttp_h2::frame::{encode_frame, parse_frame, Frame, MIN_MAX_FRAME_SIZE};
//! let mut wire = Vec::new();
//! encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"hi", pad_len: 0 }, &mut wire).unwrap();
//! let (Frame::Data { stream_id, end_stream, data, pad_len }, n) = parse_frame(&wire, MIN_MAX_FRAME_SIZE).unwrap() else { unreachable!() };
//! assert_eq!((stream_id, end_stream, data, pad_len, n), (1, true, b"hi".as_slice(), 0, wire.len()));
//! ```

use crate::error::{ErrorCode, H2Error};
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, write_atomic, OriginPayloadIter},
    capsule, ByteSink, ExtensiblePriority,
};

pub_consts! {
    "RFC 9113 §3.4 client connection preface (24 bytes)." => CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    "Length of an HTTP/2 frame header in bytes." => FRAME_HEADER_LEN: usize = 9;
    "Minimum allowed `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 §6.5.2)." => MIN_MAX_FRAME_SIZE: u32 = 16_384;
    "Maximum allowed `SETTINGS_MAX_FRAME_SIZE` (`2^24 - 1`, RFC 9113 §6.5.2)." => MAX_MAX_FRAME_SIZE: u32 = 16_777_215;
    "Maximum allowed HTTP/2 flow-control window size (`2^31 - 1`)." => MAX_WINDOW_SIZE: u32 = 0x7FFF_FFFF;
    "Default initial flow-control window size (RFC 9113 §6.5.2)." => DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535;
}

wire_enum! {
    /// HTTP/2 frame type identifiers (RFC 9113 §6, RFC 9218 §7.1).
    pub enum FrameType(u8, from_u8, as_u8, "Unknown extension frame type.") {
        Data = 0x0, "`0x0`: `DATA` frame."; Headers = 0x1, "`0x1`: `HEADERS` frame."; Priority = 0x2, "`0x2`: `PRIORITY` frame.";
        RstStream = 0x3, "`0x3`: `RST_STREAM` frame."; Settings = 0x4, "`0x4`: `SETTINGS` frame."; PushPromise = 0x5, "`0x5`: `PUSH_PROMISE` frame.";
        Ping = 0x6, "`0x6`: `PING` frame."; GoAway = 0x7, "`0x7`: `GOAWAY` frame."; WindowUpdate = 0x8, "`0x8`: `WINDOW_UPDATE` frame.";
        Continuation = 0x9, "`0x9`: `CONTINUATION` frame."; AltSvc = 0x0a, "`0x0a`: `ALTSVC` frame (RFC 7838)."; Origin = 0x0c, "`0x0c`: `ORIGIN` frame (RFC 8336).";
        PriorityUpdate = 0x10, "`0x10`: `PRIORITY_UPDATE` request stream (RFC 9218).";
        PriorityUpdatePush = 0x11, "`0x11`: `PRIORITY_UPDATE` push stream (RFC 9218).";
    }
}

/// Standard HTTP/2 frame flag bitmasks (RFC 9113 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameFlags;
impl FrameFlags {
    pub_consts! {
        "`0x01`: `END_STREAM` on `DATA` and `HEADERS`." => END_STREAM: u8 = 0x01;
        "`0x01`: `ACK` on `SETTINGS` and `PING`." => ACK: u8 = 0x01;
        "`0x04`: `END_HEADERS` on `HEADERS`, `PUSH_PROMISE`, and `CONTINUATION`." => END_HEADERS: u8 = 0x04;
        "`0x08`: `PADDED` on `DATA`, `HEADERS`, and `PUSH_PROMISE`." => PADDED: u8 = 0x08;
        "`0x20`: `PRIORITY` on `HEADERS`." => PRIORITY: u8 = 0x20;
    }
}

doc_struct! {
    /// Decoded 9-byte HTTP/2 frame header (RFC 9113 §4.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct FrameHeader { length: u32 => "24-bit payload length (`0..=16_777_215`)."; frame_type: FrameType => "Frame type."; flags: u8 => "Raw 8-bit frame flags."; stream_id: u32 => "31-bit stream identifier (reserved MSB masked out)."; }
}
doc_struct! {
    /// Stream priority fields carried by `PRIORITY` and `HEADERS` frames (RFC 9113 §6.3).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct PrioritySpec { exclusive: bool => "Exclusive stream dependency flag."; dependency: u32 => "31-bit stream dependency identifier."; weight: u8 => "Raw weight byte (`weight + 1` in `1..=256`)."; }
}
/// Parsed RFC 9218 §4 Extensible Priority parameters (`u` urgency and `i` incremental), unified on [`ExtensiblePriority`].
pub type StreamPriority = ExtensiblePriority;

wire_enum! {
    /// HTTP/2 `SETTINGS` parameter identifiers (RFC 9113 §6.5.2, RFC 8441 §3, RFC 9218 §5).
    pub enum SettingId(u16, from_u16, as_u16, "Unknown extension setting identifier (ignored per RFC 9113 §6.5.2).") {
        HeaderTableSize = 0x1, "`0x1`: `SETTINGS_HEADER_TABLE_SIZE`."; EnablePush = 0x2, "`0x2`: `SETTINGS_ENABLE_PUSH`.";
        MaxConcurrentStreams = 0x3, "`0x3`: `SETTINGS_MAX_CONCURRENT_STREAMS`."; InitialWindowSize = 0x4, "`0x4`: `SETTINGS_INITIAL_WINDOW_SIZE`.";
        MaxFrameSize = 0x5, "`0x5`: `SETTINGS_MAX_FRAME_SIZE`."; MaxHeaderListSize = 0x6, "`0x6`: `SETTINGS_MAX_HEADER_LIST_SIZE`.";
        EnableConnectProtocol = 0x8, "`0x8`: `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441)."; NoRfc7540Priorities = 0x9, "`0x9`: `SETTINGS_NO_RFC7540_PRIORITIES` (RFC 9218).";
    }
}
doc_struct! {
    /// A single decoded `SETTINGS` key-value pair.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct Setting { id: SettingId => "Setting parameter identifier."; value: u32 => "32-bit setting value."; }
}
doc_struct_enum! {
    /// Zero-copy typed representation of an HTTP/2 frame (RFC 9113 §6).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Frame<'a> {
        Data => "`DATA` frame (`0x0`)." { stream_id: u32 => "Non-zero stream ID.", end_stream: bool => "`END_STREAM` flag.", data: &'a [u8] => "Application payload (unpadded).", pad_len: u8 => "Padding length (0 when unpadded).", }
        Headers => "`HEADERS` frame (`0x1`)." { stream_id: u32 => "Non-zero stream ID.", end_stream: bool => "`END_STREAM` flag.", end_headers: bool => "`END_HEADERS` flag.", priority: Option<PrioritySpec> => "Optional priority spec.", header_block: &'a [u8] => "HPACK field block fragment.", pad_len: u8 => "Padding length (0 when unpadded).", }
        Priority => "`PRIORITY` frame (`0x2`)." { stream_id: u32 => "Non-zero stream ID.", priority: PrioritySpec => "Priority spec.", }
        RstStream => "`RST_STREAM` frame (`0x3`)." { stream_id: u32 => "Non-zero stream ID.", error_code: ErrorCode => "Termination error code.", }
        Settings => "`SETTINGS` frame (`0x4`)." { ack: bool => "`ACK` flag.", payload: &'a [u8] => "Raw payload bytes.", }
        PushPromise => "`PUSH_PROMISE` frame (`0x5`)." { stream_id: u32 => "Non-zero associated stream ID.", end_headers: bool => "`END_HEADERS` flag.", promised_stream_id: u32 => "Non-zero even promised stream ID.", header_block: &'a [u8] => "HPACK field block fragment.", pad_len: u8 => "Padding length (0 when unpadded).", }
        Ping => "`PING` frame (`0x6`)." { ack: bool => "`ACK` flag.", opaque_data: [u8; 8] => "8-byte opaque payload.", }
        GoAway => "`GOAWAY` frame (`0x7`)." { last_stream_id: u32 => "Highest stream ID sender might have processed.", error_code: ErrorCode => "Shutdown error code.", debug_data: &'a [u8] => "Optional opaque debug data.", }
        WindowUpdate => "`WINDOW_UPDATE` frame (`0x8`)." { increment: u32 => "Non-zero 31-bit increment (`1..=2^31 - 1`).", stream_id: u32 => "Stream ID (`0` for connection).", }
        Continuation => "`CONTINUATION` frame (`0x9`)." { stream_id: u32 => "Non-zero stream ID.", end_headers: bool => "`END_HEADERS` flag.", header_block: &'a [u8] => "HPACK field block fragment.", }
        AltSvc => "`ALTSVC` frame (`0x0a`, RFC 7838)." { stream_id: u32 => "Target stream ID (`0` when `origin` is non-empty).", origin: &'a [u8] => "ASCII origin (non-empty only when `stream_id == 0`).", field_value: &'a [u8] => "Alt-Svc field value.", }
        Origin => "`ORIGIN` frame (`0x0c`, RFC 8336; iterate with [`OriginIter`])." { payload: &'a [u8] => "Raw 16-bit length-prefixed ASCII origin entries.", }
        PriorityUpdate => "`PRIORITY_UPDATE` frame (`0x10`/`0x11`, RFC 9218)." { push: bool => "`true` for push (`0x11`), `false` for request (`0x10`).", prioritized_element_id: u32 => "Non-zero 31-bit prioritized ID.", priority_field_value: &'a [u8] => "Structured Fields priority value.", }
        Unknown => "Unknown extension frame (ignored per RFC 9113 §4.1)." { header: FrameHeader => "Raw frame header.", payload: &'a [u8] => "Raw frame payload.", }
    }
}
doc_struct_enum! {
    /// RFC 9297 §3.2 HTTP Capsule borrowing its payload slice directly from the stream `DATA` buffer.
    #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Capsule<'a> {
        Datagram => "RFC 9297 §3.5 `DATAGRAM` (`0x00`) capsule carrying an HTTP Datagram payload." { payload: &'a [u8] => "HTTP Datagram payload bytes.", }
        Unknown => "Unknown or extension capsule type (RFC 9297 §3.2: endpoints skip; intermediaries may forward)." { capsule_type: u64 => "Raw capsule type VarInt identifier.", value: &'a [u8] => "Raw capsule value bytes.", }
    }
}

pub use capsule::CAPSULE_TYPE_DATAGRAM;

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
macro_rules! flag_predicates { ($($name:ident => $flag:expr, $doc:literal;)*) => { $(#[doc = $doc] #[inline(always)] pub const fn $name(&self) -> bool { (self.flags & $flag) != 0 })* }; }

pub(crate) const STREAM_ID_MASK: u32 = 0x7FFF_FFFF;
const STREAM_FRAME_MASK: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 9);
const CONN_FRAME_MASK: u32 = (1 << 4) | (1 << 6) | (1 << 7) | (1 << 16) | (1 << 17);

#[derive(Clone, Copy)]
pub(crate) struct RawHeader {
    pub(crate) w0: u32,
    pub(crate) flags: u8,
    pub(crate) sid: u32,
}
impl RawHeader {
    #[inline(always)]
    pub(crate) const fn length(self) -> u32 {
        self.w0 >> 8
    }
    #[inline(always)]
    pub(crate) const fn ty(self) -> u8 {
        self.w0 as u8
    }
}
#[inline(always)]
pub(crate) fn decode_raw_header(hdr: &[u8; FRAME_HEADER_LEN]) -> RawHeader {
    let (mut a, mut b) = ([0u8; 4], [0u8; 4]);
    a.copy_from_slice(&hdr[..4]);
    b.copy_from_slice(&hdr[5..9]);
    RawHeader { w0: u32::from_be_bytes(a), flags: hdr[4], sid: u32::from_be_bytes(b) & STREAM_ID_MASK }
}
#[inline(always)]
fn setting_ok_12(p: &[u8; 12]) -> bool {
    let (mut a, mut b) = ([0u8; 4], [0u8; 4]);
    a.copy_from_slice(&p[0..4]);
    b.copy_from_slice(&p[6..10]);
    ((u32::from_le_bytes(a).wrapping_sub(0x0000_0300) | u32::from_le_bytes(b).wrapping_sub(0x0000_0300)) & 0x0080_FEFF) == 0
}
#[inline(always)]
fn be_u32(b: &[u8]) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[..4]);
    u32::from_be_bytes(a)
}
#[doc = "Verifies the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface."]
#[inline]
pub fn verify_preface(buf: &[u8]) -> Result<usize, H2Error> {
    if buf.len() >= CLIENT_PREFACE.len() {
        ensure!(&buf[..CLIENT_PREFACE.len()] == CLIENT_PREFACE, H2Error::InvalidPreface);
        Ok(CLIENT_PREFACE.len())
    } else {
        ensure!(CLIENT_PREFACE.starts_with(buf), H2Error::InvalidPreface);
        Err(H2Error::Incomplete)
    }
}
#[doc = "Appends the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface to any [`ByteSink`]."]
#[inline]
pub fn write_client_preface(out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
    out.try_extend_from_slice(CLIENT_PREFACE)?;
    Ok(CLIENT_PREFACE.len())
}

#[cold]
#[inline(never)]
fn encode_header_err(length: u32) -> H2Error {
    if length > MAX_MAX_FRAME_SIZE {
        H2Error::FrameSizeError
    } else {
        H2Error::InvalidStreamId
    }
}
impl FrameHeader {
    #[doc = "Decodes a 9-byte HTTP/2 frame header from the start of `buf`."]
    #[inline(always)]
    pub fn decode(buf: &[u8]) -> Result<Self, H2Error> {
        let raw = decode_raw_header(buf.first_chunk::<FRAME_HEADER_LEN>().ok_or(H2Error::Incomplete)?);
        Ok(Self { length: raw.length(), frame_type: FrameType::from_u8(raw.ty()), flags: raw.flags, stream_id: raw.sid })
    }
    #[doc = "Encodes this 9-byte frame header into `dst`."]
    #[inline(always)]
    pub fn encode(&self, dst: &mut [u8; FRAME_HEADER_LEN]) -> Result<(), H2Error> {
        if ((self.length & !MAX_MAX_FRAME_SIZE) | (self.stream_id & !STREAM_ID_MASK)) != 0 {
            return Err(encode_header_err(self.length));
        }
        let w = ((self.length << 8) | (self.frame_type.as_u8() as u32)).to_be_bytes();
        let s = self.stream_id.to_be_bytes();
        dst[0..4].copy_from_slice(&w);
        dst[4] = self.flags;
        dst[5..9].copy_from_slice(&s);
        Ok(())
    }
    #[doc = "Appends the encoded 9-byte frame header to any [`ByteSink`]."]
    #[inline]
    pub fn encode_into(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
        let mut buf = [0u8; FRAME_HEADER_LEN];
        self.encode(&mut buf)?;
        out.try_extend_from_slice(&buf)?;
        Ok(())
    }
    #[doc = "Appends the encoded 9-byte frame header to `out` (alias for [`Self::encode_into`])."]
    #[inline]
    pub fn encode_to_vec(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
        self.encode_into(out)
    }
    flag_predicates! {
        is_end_stream => FrameFlags::END_STREAM, "Returns `true` if `END_STREAM` is set."; is_ack => FrameFlags::ACK, "Returns `true` if `ACK` is set.";
        is_end_headers => FrameFlags::END_HEADERS, "Returns `true` if `END_HEADERS` is set."; is_padded => FrameFlags::PADDED, "Returns `true` if `PADDED` is set."; is_priority => FrameFlags::PRIORITY, "Returns `true` if `PRIORITY` is set.";
    }
}
impl PrioritySpec {
    #[inline]
    fn decode(buf: &[u8]) -> Result<Self, H2Error> {
        ensure!(buf.len() >= 5, H2Error::FrameSizeError);
        let raw = be_u32(buf);
        Ok(Self { exclusive: (raw & 0x8000_0000) != 0, dependency: raw & STREAM_ID_MASK, weight: buf[4] })
    }
    #[inline]
    fn to_bytes(self) -> Result<[u8; 5], H2Error> {
        ensure!(self.dependency <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        let d = (self.dependency | if self.exclusive { 0x8000_0000 } else { 0 }).to_be_bytes();
        Ok([d[0], d[1], d[2], d[3], self.weight])
    }
}
impl Setting {
    #[inline(always)]
    pub(crate) const fn from_bytes(b: &[u8; 6]) -> Self {
        Self { id: SettingId::from_u16(u16::from_be_bytes([b[0], b[1]])), value: u32::from_be_bytes([b[2], b[3], b[4], b[5]]) }
    }
    #[doc = "Validates this setting's value according to RFC 9113 §6.5.2, RFC 8441 §3, and RFC 9218 §5."]
    #[inline]
    pub const fn validate(&self) -> Result<(), H2Error> {
        match self.id {
            SettingId::EnablePush | SettingId::EnableConnectProtocol | SettingId::NoRfc7540Priorities if self.value > 1 => Err(H2Error::ProtocolError),
            SettingId::InitialWindowSize if self.value > MAX_WINDOW_SIZE => Err(H2Error::FlowControlError),
            SettingId::MaxFrameSize if self.value < MIN_MAX_FRAME_SIZE || self.value > MAX_MAX_FRAME_SIZE => Err(H2Error::ProtocolError),
            _ => Ok(()),
        }
    }
}
#[doc = "Zero-copy iterator over validated 6-byte entries in a `SETTINGS` frame payload."]
#[derive(Clone, Copy, Debug)]
pub struct SettingsIter<'a> {
    payload: &'a [u8],
}
impl<'a> SettingsIter<'a> {
    #[doc = "Creates an iterator over a validated `SETTINGS` payload (length must be a multiple of 6)."]
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { payload }
    }
}
impl Iterator for SettingsIter<'_> {
    type Item = Result<Setting, H2Error>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (c, rest) = self.payload.split_first_chunk::<6>()?;
        self.payload = rest;
        let s = Setting::from_bytes(c);
        Some(s.validate().map(|()| s))
    }
}
#[doc = "Zero-copy iterator over 16-bit length-prefixed ASCII origin entries in an `ORIGIN` frame payload (RFC 8336 §2)."]
#[derive(Clone, Copy, Debug)]
pub struct OriginIter<'a> {
    inner: OriginPayloadIter<'a>,
}
impl<'a> OriginIter<'a> {
    #[doc = "Creates an iterator over an `ORIGIN` frame payload."]
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { inner: OriginPayloadIter::new(payload) }
    }
}
impl<'a> Iterator for OriginIter<'a> {
    type Item = Result<&'a [u8], H2Error>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|r| r.map_err(|_| H2Error::FrameSizeError))
    }
}
impl core::iter::FusedIterator for OriginIter<'_> {}

#[inline]
fn strip_padding(payload: &[u8], padded: bool) -> Result<(&[u8], u8), H2Error> {
    if !padded {
        return Ok((payload, 0));
    }
    let (&p, rest) = payload.split_first().ok_or(H2Error::InvalidPadding)?;
    ensure!((p as usize) < payload.len(), H2Error::InvalidPadding);
    Ok((&rest[..rest.len() - p as usize], p))
}
#[inline(always)]
const fn is_fast_unpadded_stream_flags(raw: RawHeader, ty: u8) -> bool {
    raw.sid != 0 && (raw.flags & (FrameFlags::PADDED | (ty << 5))) == 0
}
#[inline(always)]
pub(crate) fn fast_unpadded_stream_payload(raw: RawHeader, rest: &[u8], max_frame_size: u32) -> Option<(u8, &[u8], usize)> {
    let (length, ty) = (raw.length(), raw.ty());
    let len = length as usize;
    if length <= max_frame_size && len <= rest.len() && ty <= 1 && is_fast_unpadded_stream_flags(raw, ty) {
        Some((ty, &rest[..len], FRAME_HEADER_LEN + len))
    } else {
        None
    }
}
#[inline(always)]
fn parse_frame_fast<const VALIDATE_SETTINGS: bool>(raw: RawHeader, rest: &[u8], max_frame_size: u32) -> Option<(Frame<'_>, usize)> {
    let (length, ty) = (raw.length(), raw.ty());
    let len = length as usize;
    if length <= max_frame_size && len <= rest.len() {
        let (payload, end) = (&rest[..len], FRAME_HEADER_LEN + len);
        if ty <= 1 {
            if raw.sid != 0 && (raw.flags & (FrameFlags::PADDED | (ty << 5))) == 0 {
                if ty == 1 {
                    return Some((
                        Frame::Headers {
                            stream_id: raw.sid,
                            end_stream: (raw.flags & FrameFlags::END_STREAM) != 0,
                            end_headers: (raw.flags & FrameFlags::END_HEADERS) != 0,
                            priority: None,
                            header_block: payload,
                            pad_len: 0,
                        },
                        end,
                    ));
                }
                return Some((Frame::Data { stream_id: raw.sid, end_stream: (raw.flags & FrameFlags::END_STREAM) != 0, data: payload, pad_len: 0 }, end));
            }
        } else if raw.w0 == 0x0000_0c04 && (((raw.flags & FrameFlags::ACK) as u32) | raw.sid) == 0 && (!VALIDATE_SETTINGS || payload.first_chunk::<12>().is_some_and(setting_ok_12)) {
            return Some((Frame::Settings { ack: false, payload }, FRAME_HEADER_LEN + 12));
        } else if raw.w0 == 0x0000_0408
            && let Some(&b) = payload.first_chunk::<4>()
        {
            let inc = u32::from_be_bytes(b) & STREAM_ID_MASK;
            if inc != 0 {
                return Some((Frame::WindowUpdate { stream_id: raw.sid, increment: inc }, FRAME_HEADER_LEN + 4));
            }
        } else if !VALIDATE_SETTINGS && raw.w0 == 0x0000_0004 && (raw.flags & FrameFlags::ACK) != 0 && raw.sid == 0 {
            return Some((Frame::Settings { ack: true, payload }, FRAME_HEADER_LEN));
        }
    }
    None
}
#[doc = "Parses a single HTTP/2 frame from `buf`, enforcing `max_frame_size` and RFC 9113 / RFC 9218 framing rules."]
#[inline(always)]
pub fn parse_frame(buf: &[u8], max_frame_size: u32) -> Result<(Frame<'_>, usize), H2Error> {
    if let Some((hdr, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>()
        && let Some(v) = parse_frame_fast::<true>(decode_raw_header(hdr), rest, max_frame_size)
    {
        return Ok(v);
    }
    parse_frame_slow(buf, max_frame_size, true)
}
#[inline(always)]
pub(crate) fn parse_frame_for_conn_raw(raw: RawHeader, rest: &[u8], max_frame_size: u32) -> Result<(Frame<'_>, usize), H2Error> {
    if let Some(v) = parse_frame_fast::<false>(raw, rest, max_frame_size) {
        return Ok(v);
    }
    parse_frame_slow_raw(raw, rest, max_frame_size, false)
}
#[cold]
#[inline(never)]
fn parse_frame_slow(buf: &[u8], max_frame_size: u32, validate_settings: bool) -> Result<(Frame<'_>, usize), H2Error> {
    let Some((hdr, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() else {
        return Err(H2Error::Incomplete);
    };
    parse_frame_slow_raw(decode_raw_header(hdr), rest, max_frame_size, validate_settings)
}
#[cold]
#[inline(never)]
fn parse_frame_slow_raw<'a>(raw: RawHeader, rest: &'a [u8], max_frame_size: u32, validate_settings: bool) -> Result<(Frame<'a>, usize), H2Error> {
    let (length, ty) = (raw.length(), raw.ty());
    let len = length as usize;
    if length > max_frame_size {
        return Err(H2Error::FrameSizeError);
    }
    let Some(payload) = rest.get(..len) else {
        return Err(H2Error::Incomplete);
    };
    let (sid, flags, end) = (raw.sid, raw.flags, FRAME_HEADER_LEN + len);
    if ty < 18 {
        let bit = 1u32 << ty;
        if (bit & STREAM_FRAME_MASK) != 0 {
            ensure!(sid != 0, H2Error::InvalidStreamId);
        } else if (bit & CONN_FRAME_MASK) != 0 {
            ensure!(sid == 0, H2Error::InvalidStreamId);
        }
    }
    let frame = match FrameType::from_u8(ty) {
        FrameType::Data => {
            let (data, pad_len) = strip_padding(payload, (flags & FrameFlags::PADDED) != 0)?;
            Frame::Data { stream_id: sid, end_stream: (flags & FrameFlags::END_STREAM) != 0, data, pad_len }
        }
        FrameType::Headers => {
            let (mut body, pad_len) = strip_padding(payload, (flags & FrameFlags::PADDED) != 0)?;
            let priority = if (flags & FrameFlags::PRIORITY) != 0 {
                let p = PrioritySpec::decode(body)?;
                ensure!(p.dependency != sid, H2Error::ProtocolError);
                body = &body[5..];
                Some(p)
            } else {
                None
            };
            Frame::Headers { stream_id: sid, end_stream: (flags & FrameFlags::END_STREAM) != 0, end_headers: (flags & FrameFlags::END_HEADERS) != 0, priority, header_block: body, pad_len }
        }
        FrameType::Priority => {
            ensure!(payload.len() == 5, H2Error::StreamFrameSizeError);
            let priority = PrioritySpec::decode(payload)?;
            ensure!(priority.dependency != sid, H2Error::StreamProtocolError);
            Frame::Priority { stream_id: sid, priority }
        }
        FrameType::RstStream => {
            ensure!(payload.len() == 4, H2Error::FrameSizeError);
            Frame::RstStream { stream_id: sid, error_code: ErrorCode::from_u32(be_u32(payload)) }
        }
        FrameType::Settings => {
            let ack = (flags & FrameFlags::ACK) != 0;
            validate_settings_payload(ack, payload, validate_settings)?;
            Frame::Settings { ack, payload }
        }
        FrameType::PushPromise => {
            let (body, pad_len) = strip_padding(payload, (flags & FrameFlags::PADDED) != 0)?;
            ensure!(body.len() >= 4, H2Error::FrameSizeError);
            let pid = be_u32(body) & STREAM_ID_MASK;
            ensure!(pid != 0 && (pid & 1) == 0, H2Error::InvalidStreamId);
            Frame::PushPromise { stream_id: sid, end_headers: (flags & FrameFlags::END_HEADERS) != 0, promised_stream_id: pid, header_block: &body[4..], pad_len }
        }
        FrameType::Ping => Frame::Ping { ack: (flags & FrameFlags::ACK) != 0, opaque_data: *payload.first_chunk::<8>().filter(|_| payload.len() == 8).ok_or(H2Error::FrameSizeError)? },
        FrameType::GoAway => {
            ensure!(payload.len() >= 8, H2Error::FrameSizeError);
            Frame::GoAway { last_stream_id: be_u32(payload) & STREAM_ID_MASK, error_code: ErrorCode::from_u32(be_u32(&payload[4..8])), debug_data: &payload[8..] }
        }
        FrameType::WindowUpdate => {
            return Err(if payload.len() != 4 {
                H2Error::FrameSizeError
            } else if sid == 0 {
                H2Error::ProtocolError
            } else {
                H2Error::StreamProtocolError
            })
        }
        FrameType::Continuation => Frame::Continuation { stream_id: sid, end_headers: (flags & FrameFlags::END_HEADERS) != 0, header_block: payload },
        FrameType::AltSvc => {
            let (hdr, rest) = payload.split_first_chunk::<2>().ok_or(H2Error::FrameSizeError)?;
            let (origin, field_value) = rest.split_at_checked(u16::from_be_bytes(*hdr) as usize).ok_or(H2Error::FrameSizeError)?;
            Frame::AltSvc { stream_id: sid, origin, field_value }
        }
        FrameType::Origin => {
            if sid != 0 || flags != 0 {
                Frame::Unknown { header: FrameHeader { length, frame_type: FrameType::Origin, flags, stream_id: sid }, payload }
            } else {
                OriginIter::new(payload).try_for_each(|e| e.map(|_| ()))?;
                Frame::Origin { payload }
            }
        }
        FrameType::PriorityUpdate | FrameType::PriorityUpdatePush => {
            ensure!(payload.len() >= 4, H2Error::FrameSizeError);
            let (id, push) = (be_u32(payload) & STREAM_ID_MASK, ty == 0x11);
            ensure!(id != 0 && ((id & 1) == 0) == push, H2Error::InvalidStreamId);
            Frame::PriorityUpdate { push, prioritized_element_id: id, priority_field_value: &payload[4..] }
        }
        FrameType::Unknown(t) => Frame::Unknown { header: FrameHeader { length, frame_type: FrameType::Unknown(t), flags, stream_id: sid }, payload },
    };
    Ok((frame, end))
}
#[inline]
fn validate_settings_payload(ack: bool, payload: &[u8], validate_entries: bool) -> Result<(), H2Error> {
    ensure!((ack && payload.is_empty()) || (!ack && payload.len().is_multiple_of(6)), H2Error::FrameSizeError);
    if validate_entries {
        SettingsIter::new(payload).try_for_each(|s| s.map(|_| ()))?;
    }
    Ok(())
}
#[inline(always)]
fn copy_frame_parts(dst: &mut [u8], hdr: &[u8; FRAME_HEADER_LEN], p0: &[u8], p1: &[u8], pad_zeros: usize) {
    dst[..FRAME_HEADER_LEN].copy_from_slice(hdr);
    let mut off = FRAME_HEADER_LEN;
    if !p0.is_empty() {
        dst[off..off + p0.len()].copy_from_slice(p0);
        off += p0.len();
    }
    if !p1.is_empty() {
        dst[off..off + p1.len()].copy_from_slice(p1);
        off += p1.len();
    }
    if pad_zeros != 0 {
        dst[off..off + pad_zeros].fill(0);
    }
}
#[inline]
pub(crate) fn write_frame_parts(hdr: &[u8; FRAME_HEADER_LEN], p0: &[u8], p1: &[u8], pad_zeros: usize, out: &mut dyn ByteSink) -> Result<(), H2Error> {
    let total = FRAME_HEADER_LEN + p0.len() + p1.len() + pad_zeros;
    if let Some(dst) = out.try_claim_slice(total) {
        copy_frame_parts(dst, hdr, p0, p1, pad_zeros);
        return Ok(());
    }
    if total <= 512 {
        let mut buf = [0u8; 512];
        copy_frame_parts(&mut buf[..total], hdr, p0, p1, pad_zeros);
        out.try_extend_from_slice(&buf[..total])?;
        return Ok(());
    }
    out.try_extend_from_slice(hdr)?;
    if !p0.is_empty() {
        out.try_extend_from_slice(p0)?;
    }
    if !p1.is_empty() {
        out.try_extend_from_slice(p1)?;
    }
    if pad_zeros != 0 {
        out.try_extend_zeros(pad_zeros)?;
    }
    Ok(())
}
#[inline]
fn write_small<const N: usize>(frame_type: FrameType, flags: u8, sid: u32, body: &[u8; N], out: &mut dyn ByteSink) -> Result<(), H2Error> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    FrameHeader { length: N as u32, frame_type, flags, stream_id: sid }.encode(&mut hdr)?;
    let mut buf = [0u8; 17];
    buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
    buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + N].copy_from_slice(body);
    out.try_extend_from_slice(&buf[..FRAME_HEADER_LEN + N])?;
    Ok(())
}
#[inline]
fn write_padded(frame_type: FrameType, flags: u8, sid: u32, prefix: &[u8], body: &[u8], pad_len: u8, out: &mut dyn ByteSink) -> Result<(), H2Error> {
    let payload_len = prefix.len().checked_add(body.len()).and_then(|n| n.checked_add(if pad_len > 0 { 1 + pad_len as usize } else { 0 })).ok_or(H2Error::FrameSizeError)?;
    ensure!(payload_len <= MAX_MAX_FRAME_SIZE as usize, H2Error::FrameSizeError);
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    FrameHeader { length: payload_len as u32, frame_type, flags: flags | flag_if!(pad_len > 0, FrameFlags::PADDED), stream_id: sid }.encode(&mut hdr)?;
    debug_assert!(prefix.len() <= 8);
    let mut pre = [0u8; 9];
    let mut pn = 0usize;
    if pad_len > 0 {
        pre[0] = pad_len;
        pn = 1;
    }
    if !prefix.is_empty() {
        pre[pn..pn + prefix.len()].copy_from_slice(prefix);
        pn += prefix.len();
    }
    write_frame_parts(&hdr, &pre[..pn], body, pad_len as usize, out)
}
#[inline(never)]
fn encode_frame_dyn(frame: &Frame<'_>, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    write_atomic(out, |out| match *frame {
        Frame::Data { stream_id, end_stream, data, pad_len } => {
            check_sid!(stream_id);
            write_padded(FrameType::Data, flag_if!(end_stream, FrameFlags::END_STREAM), stream_id, &[], data, pad_len, out)
        }
        Frame::Headers { stream_id, end_stream, end_headers, priority, header_block, pad_len } => {
            check_sid!(stream_id);
            let pbuf = match priority {
                Some(p) => {
                    ensure!(p.dependency != stream_id, H2Error::ProtocolError);
                    Some(p.to_bytes()?)
                }
                None => None,
            };
            write_padded(
                FrameType::Headers,
                flag_if!(end_stream, FrameFlags::END_STREAM) | flag_if!(end_headers, FrameFlags::END_HEADERS) | flag_if!(pbuf.is_some(), FrameFlags::PRIORITY),
                stream_id,
                pbuf.as_ref().map_or(&[][..], |b| &b[..]),
                header_block,
                pad_len,
                out,
            )
        }
        Frame::Priority { stream_id, priority } => {
            check_sid!(stream_id);
            ensure!(priority.dependency != stream_id, H2Error::ProtocolError);
            write_small(FrameType::Priority, 0, stream_id, &priority.to_bytes()?, out)
        }
        Frame::RstStream { stream_id, error_code } => {
            check_sid!(stream_id);
            write_small(FrameType::RstStream, 0, stream_id, &error_code.as_u32().to_be_bytes(), out)
        }
        Frame::Settings { ack, payload } => {
            validate_settings_payload(ack, payload, true)?;
            write_padded(FrameType::Settings, flag_if!(ack, FrameFlags::ACK), 0, &[], payload, 0, out)
        }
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
        Frame::Continuation { stream_id, end_headers, header_block } => {
            check_sid!(stream_id);
            write_padded(FrameType::Continuation, flag_if!(end_headers, FrameFlags::END_HEADERS), stream_id, &[], header_block, 0, out)
        }
        Frame::AltSvc { stream_id, origin, field_value } => {
            ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
            let olen = u16::try_from(origin.len()).map_err(|_| H2Error::FrameSizeError)?;
            let plen = 2usize.checked_add(origin.len()).and_then(|n| n.checked_add(field_value.len())).ok_or(H2Error::FrameSizeError)?;
            ensure!(plen <= MAX_MAX_FRAME_SIZE as usize, H2Error::FrameSizeError);
            let mut hdr = [0u8; FRAME_HEADER_LEN];
            FrameHeader { length: plen as u32, frame_type: FrameType::AltSvc, flags: 0, stream_id }.encode(&mut hdr)?;
            if origin.is_empty() {
                write_frame_parts(&hdr, &olen.to_be_bytes(), field_value, 0, out)
            } else {
                out.reserve(FRAME_HEADER_LEN + plen);
                write_frame_parts(&hdr, &olen.to_be_bytes(), origin, 0, out)?;
                out.try_extend_from_slice(field_value)?;
                Ok(())
            }
        }
        Frame::Origin { payload } => {
            OriginIter::new(payload).try_for_each(|e| e.map(|_| ()))?;
            write_padded(FrameType::Origin, 0, 0, &[], payload, 0, out)
        }
        Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => {
            ensure!(prioritized_element_id != 0 && prioritized_element_id <= STREAM_ID_MASK && ((prioritized_element_id & 1) == 0) == push, H2Error::InvalidStreamId);
            write_padded(if push { FrameType::PriorityUpdatePush } else { FrameType::PriorityUpdate }, 0, 0, &prioritized_element_id.to_be_bytes(), priority_field_value, 0, out)
        }
        Frame::Unknown { header, payload } => {
            ensure!(header.stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
            ensure!(header.length as usize == payload.len(), H2Error::FrameSizeError);
            write_padded(header.frame_type, header.flags, header.stream_id, &[], payload, 0, out)
        }
    })
}
#[doc = "Encodes a [`Frame`] onto any [`ByteSink`], returning the number of bytes written."]
#[inline(always)]
pub fn encode_frame(frame: &Frame<'_>, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
    encode_frame_dyn(frame, &mut as_dyn_sink(out))
}
#[inline(never)]
pub(crate) fn encode_settings_with_dyn(settings: &[Setting], out: &mut dyn ByteSink, on_setting: &mut dyn FnMut(Setting) -> Result<(), H2Error>) -> Result<usize, H2Error> {
    let payload_len = settings.len().checked_mul(6).ok_or(H2Error::FrameSizeError)?;
    ensure!(payload_len <= MAX_MAX_FRAME_SIZE as usize, H2Error::FrameSizeError);
    let total = FRAME_HEADER_LEN + payload_len;
    out.reserve(total);
    write_atomic(out, |out| {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        FrameHeader { length: payload_len as u32, frame_type: FrameType::Settings, flags: 0, stream_id: 0 }.encode(&mut hdr)?;
        if let Some(dst) = out.try_claim_slice(total) {
            dst[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
            let mut off = FRAME_HEADER_LEN;
            for &s in settings {
                on_setting(s)?;
                dst[off..off + 2].copy_from_slice(&s.id.as_u16().to_be_bytes());
                dst[off + 2..off + 6].copy_from_slice(&s.value.to_be_bytes());
                off += 6;
            }
            return Ok(());
        }
        out.try_extend_from_slice(&hdr)?;
        for &s in settings {
            on_setting(s)?;
            let (id, v) = (s.id.as_u16().to_be_bytes(), s.value.to_be_bytes());
            out.try_extend_from_slice(&[id[0], id[1], v[0], v[1], v[2], v[3]])?;
        }
        Ok(())
    })
}
#[inline(always)]
pub(crate) fn encode_settings_unchecked(settings: &[Setting], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    encode_settings_with_dyn(settings, out, &mut |_| Ok(()))
}
#[inline(never)]
fn encode_settings_dyn(settings: &[Setting], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    encode_settings_with_dyn(settings, out, &mut |s| s.validate())
}
#[doc = "Encodes a slice of [`Setting`] parameters into a `SETTINGS` frame on any [`ByteSink`]."]
#[inline(always)]
pub fn encode_settings(settings: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
    encode_settings_dyn(settings, &mut as_dyn_sink(out))
}

#[inline(always)]
const fn map_capsule_err(e: capsule::CapsuleCodecError) -> H2Error {
    match e {
        capsule::CapsuleCodecError::Incomplete => H2Error::Incomplete,
        capsule::CapsuleCodecError::BufferTooSmall => H2Error::BufferTooSmall,
        _ => H2Error::CapsuleError,
    }
}
impl<'a> Capsule<'a> {
    #[doc = "Returns the wire VarInt capsule type identifier."]
    #[inline]
    pub const fn capsule_type(&self) -> u64 {
        match *self {
            Self::Datagram { .. } => CAPSULE_TYPE_DATAGRAM,
            Self::Unknown { capsule_type, .. } => capsule_type,
        }
    }
    #[doc = "Returns the borrowed capsule value/payload slice."]
    #[inline]
    pub const fn payload(&self) -> &'a [u8] {
        match *self {
            Self::Datagram { payload } => payload,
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
const fn make_capsule(capsule_type: u64, value: &[u8]) -> Capsule<'_> {
    if capsule_type == CAPSULE_TYPE_DATAGRAM {
        Capsule::Datagram { payload: value }
    } else {
        Capsule::Unknown { capsule_type, value }
    }
}
#[doc = "Decodes a single RFC 9297 §3.2 HTTP Capsule (`Type` VarInt + `Length` VarInt + `Value`) from `buf`."]
#[inline]
pub fn decode_capsule(buf: &[u8], max_capsule_len: usize) -> Result<(Capsule<'_>, usize), H2Error> {
    let (ty, value, total) = capsule::decode_raw_capsule(buf, max_capsule_len).map_err(map_capsule_err)?;
    Ok((make_capsule(ty, value), total))
}
#[inline(never)]
fn encode_capsule_dyn(capsule: &Capsule<'_>, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    capsule::encode_raw_capsule_parts(capsule.capsule_type(), &[], capsule.payload(), out).map_err(map_capsule_err)
}
#[doc = "Encodes an RFC 9297 §3.2 [`Capsule`] directly into any [`ByteSink`] with zero intermediate heap allocations."]
#[inline(always)]
pub fn encode_capsule<S: ByteSink + ?Sized>(capsule: &Capsule<'_>, out: &mut S) -> Result<usize, H2Error> {
    encode_capsule_dyn(capsule, &mut as_dyn_sink(out))
}
#[doc = "Bounded streaming RFC 9297 §3.2 HTTP Capsule reader reassembling capsules across incremental HTTP/2 `DATA` slices."]
#[derive(Clone, Debug)]
pub struct CapsuleReader {
    inner: capsule::RawCapsuleReader,
}
impl CapsuleReader {
    #[doc = "Creates a new [`CapsuleReader`] enforcing `max_capsule_len` bytes per capsule payload."]
    #[inline]
    pub const fn new(max_capsule_len: usize) -> Self {
        Self { inner: capsule::RawCapsuleReader::new(max_capsule_len) }
    }
    pub_getters! {
        #[inline] const max_capsule_len(&self) -> usize => self.inner.max_capsule_len(), "Returns the configured maximum capsule payload length in bytes.";
        #[inline] const is_empty(&self) -> bool => self.inner.is_empty(), "Returns `true` if no partial capsule header or payload bytes are currently buffered.";
        #[inline] buffered_len(&self) -> usize => self.inner.buffered_len(), "Returns the number of partial capsule bytes currently buffered awaiting completion.";
    }
    #[doc = "Verifies that no truncated trailing capsule bytes remain at stream end (`END_STREAM`), returning stream-scoped [`H2Error::CapsuleError`] if truncated."]
    #[inline]
    pub const fn finish(&self) -> Result<(), H2Error> {
        if self.inner.is_empty() {
            Ok(())
        } else {
            Err(H2Error::CapsuleError)
        }
    }
    #[doc = "Resets all buffered partial capsule state."]
    #[inline]
    pub fn clear(&mut self) {
        self.inner.clear();
    }
    #[inline]
    pub(crate) fn set_max_capsule_len(&mut self, max_capsule_len: usize) {
        self.inner.set_max_capsule_len(max_capsule_len);
    }
    #[doc = "Feeds an incremental stream `DATA` slice, invoking `on_capsule` for each complete [`Capsule`] and returning the count decoded."]
    pub fn feed(&mut self, chunk: &[u8], mut on_capsule: impl FnMut(Capsule<'_>)) -> Result<usize, H2Error> {
        self.inner.feed(chunk, map_capsule_err, |ty, payload| {
            on_capsule(make_capsule(ty, payload));
            Ok(())
        })
    }
}
