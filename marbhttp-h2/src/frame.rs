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
    pub struct FrameHeader {
        length: u32 => "24-bit payload length (`0..=16_777_215`)."; frame_type: FrameType => "Frame type."; flags: u8 => "Raw 8-bit frame flags."; stream_id: u32 => "31-bit stream ID (reserved MSB masked out).";
    }
}
doc_struct! {
    /// Stream priority fields carried by `PRIORITY` and `HEADERS` frames (RFC 9113 §6.3).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct PrioritySpec { exclusive: bool => "Exclusive stream dependency flag."; dependency: u32 => "31-bit stream dependency identifier."; weight: u8 => "Raw weight byte (`weight + 1` in `1..=256`)."; }
}
/// Parsed RFC 9218 §4 Extensible Priority parameters (`u` urgency and `i` incremental), unified on [`ExtensiblePriority`].
pub type StreamPriority = ExtensiblePriority;
wire_enum! {
    /// HTTP/2 `SETTINGS` parameter identifiers (RFC 9113 §6.5.2, RFC 8441 §3, RFC 9218 §5, draft-ietf-webtrans-http2).
    pub enum SettingId(u16, from_u16, as_u16, "Unknown extension setting identifier (ignored per RFC 9113 §6.5.2).") {
        HeaderTableSize = 0x1, "`0x1`: `SETTINGS_HEADER_TABLE_SIZE`."; EnablePush = 0x2, "`0x2`: `SETTINGS_ENABLE_PUSH`.";
        MaxConcurrentStreams = 0x3, "`0x3`: `SETTINGS_MAX_CONCURRENT_STREAMS`."; InitialWindowSize = 0x4, "`0x4`: `SETTINGS_INITIAL_WINDOW_SIZE`.";
        MaxFrameSize = 0x5, "`0x5`: `SETTINGS_MAX_FRAME_SIZE`."; MaxHeaderListSize = 0x6, "`0x6`: `SETTINGS_MAX_HEADER_LIST_SIZE`.";
        EnableConnectProtocol = 0x8, "`0x8`: `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441)."; NoRfc7540Priorities = 0x9, "`0x9`: `SETTINGS_NO_RFC7540_PRIORITIES` (RFC 9218).";
        WtMaxSessions = 0x2b60, "`0x2b60`: `SETTINGS_WT_MAX_SESSIONS` (draft-ietf-webtrans-http2).";
        WtInitialMaxData = 0x2b61, "`0x2b61`: `SETTINGS_WT_INITIAL_MAX_DATA` (draft-ietf-webtrans-http2).";
        WtInitialMaxStreamDataUni = 0x2b62, "`0x2b62`: `SETTINGS_WT_INITIAL_MAX_STREAM_DATA_UNI` (draft-ietf-webtrans-http2).";
        WtInitialMaxStreamDataBidi = 0x2b63, "`0x2b63`: `SETTINGS_WT_INITIAL_MAX_STREAM_DATA_BIDI` (draft-ietf-webtrans-http2).";
        WtInitialMaxStreamsUni = 0x2b64, "`0x2b64`: `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` (draft-ietf-webtrans-http2).";
        WtInitialMaxStreamsBidi = 0x2b65, "`0x2b65`: `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` (draft-ietf-webtrans-http2).";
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
        Data => "`DATA` frame (`0x0`)." { stream_id: u32 => "Non-zero stream ID.", end_stream: bool => "`END_STREAM` flag.", data: &'a [u8] => "Unpadded payload.", pad_len: u8 => "Padding length (0 if unpadded).", }
        Headers => "`HEADERS` frame (`0x1`)." {
            stream_id: u32 => "Non-zero stream ID.",
            end_stream: bool => "`END_STREAM` flag.",
            end_headers: bool => "`END_HEADERS` flag.",
            priority: Option<PrioritySpec> => "Optional priority spec.",
            header_block: &'a [u8] => "HPACK field block fragment.",
            pad_len: u8 => "Padding length (0 when unpadded).",
        }
        Priority => "`PRIORITY` frame (`0x2`)." { stream_id: u32 => "Non-zero stream ID.", priority: PrioritySpec => "Priority spec.", }
        RstStream => "`RST_STREAM` frame (`0x3`)." { stream_id: u32 => "Non-zero stream ID.", error_code: ErrorCode => "Termination error code.", }
        Settings => "`SETTINGS` frame (`0x4`)." { ack: bool => "`ACK` flag.", payload: &'a [u8] => "Raw payload bytes.", }
        PushPromise => "`PUSH_PROMISE` frame (`0x5`)." {
            stream_id: u32 => "Non-zero associated stream ID.",
            end_headers: bool => "`END_HEADERS` flag.",
            promised_stream_id: u32 => "Non-zero even promised stream ID.",
            header_block: &'a [u8] => "HPACK field block fragment.",
            pad_len: u8 => "Padding length (0 when unpadded).",
        }
        Ping => "`PING` frame (`0x6`)." { ack: bool => "`ACK` flag.", opaque_data: [u8; 8] => "8-byte opaque payload.", }
        GoAway => "`GOAWAY` frame (`0x7`)." { last_stream_id: u32 => "Highest stream ID processed.", error_code: ErrorCode => "Shutdown error code.", debug_data: &'a [u8] => "Optional opaque debug data.", }
        WindowUpdate => "`WINDOW_UPDATE` frame (`0x8`)." { increment: u32 => "Non-zero 31-bit increment (`1..=2^31 - 1`).", stream_id: u32 => "Stream ID (`0` for connection).", }
        Continuation => "`CONTINUATION` frame (`0x9`)." { stream_id: u32 => "Non-zero stream ID.", end_headers: bool => "`END_HEADERS` flag.", header_block: &'a [u8] => "HPACK field block fragment.", }
        AltSvc => "`ALTSVC` (`0x0a`, RFC 7838)." { stream_id: u32 => "Stream ID (`0` if `origin` non-empty).", origin: &'a [u8] => "ASCII origin (`stream_id == 0` only).", field_value: &'a [u8] => "Alt-Svc value.", }
        Origin => "`ORIGIN` frame (`0x0c`, RFC 8336; iterate with [`OriginIter`])." { payload: &'a [u8] => "Raw 16-bit length-prefixed ASCII origin entries.", }
        PriorityUpdate => "`PRIORITY_UPDATE` (`0x10`/`0x11`)." { push: bool => "Push (`0x11`) vs request (`0x10`).", prioritized_element_id: u32 => "31-bit target ID.", priority_field_value: &'a [u8] => "SF value.", }
        Unknown => "Unknown extension frame (ignored per RFC 9113 §4.1)." { header: FrameHeader => "Raw frame header.", payload: &'a [u8] => "Raw frame payload.", }
    }
}
pub use capsule::{Capsule, CAPSULE_TYPE_DATAGRAM};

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
fn write_raw_header(dst: &mut [u8], length: u32, frame_type: u8, flags: u8, stream_id: u32) {
    let w = ((length << 8) | (frame_type as u32)).to_be_bytes();
    let s = stream_id.to_be_bytes();
    dst[..4].copy_from_slice(&w);
    dst[4] = flags;
    dst[5..9].copy_from_slice(&s);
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
/// Appends the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface to any [`ByteSink`].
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
    /// Decodes a 9-byte HTTP/2 frame header from the start of `buf`.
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
        write_raw_header(dst, self.length, self.frame_type.as_u8(), self.flags, self.stream_id);
        Ok(())
    }
    /// Appends the encoded 9-byte frame header to any [`ByteSink`].
    #[inline]
    pub fn encode_into(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
        let mut buf = [0u8; FRAME_HEADER_LEN];
        self.encode(&mut buf)?;
        out.try_extend_from_slice(&buf)?;
        Ok(())
    }
    /// Appends the encoded 9-byte frame header to `out` (alias for [`Self::encode_into`]).
    #[inline]
    pub fn encode_to_vec(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
        self.encode_into(out)
    }
    flag_predicates! {
        is_end_stream => FrameFlags::END_STREAM, "Returns `true` if `END_STREAM` is set."; is_ack => FrameFlags::ACK, "Returns `true` if `ACK` is set.";
        is_end_headers => FrameFlags::END_HEADERS, "Returns `true` if `END_HEADERS` is set.";
        is_padded => FrameFlags::PADDED, "Returns `true` if `PADDED` is set."; is_priority => FrameFlags::PRIORITY, "Returns `true` if `PRIORITY` is set.";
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
    /// Creates an iterator over an `ORIGIN` frame payload.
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
fn parse_frame_buf<const VALIDATE_SETTINGS: bool>(buf: &[u8], max_frame_size: u32) -> Result<(Frame<'_>, usize), H2Error> {
    if let Some(hdr) = buf.first_chunk::<FRAME_HEADER_LEN>() {
        let raw = decode_raw_header(hdr);
        let (length, ty) = (raw.length(), raw.ty());
        let end = FRAME_HEADER_LEN + (length as usize);
        if length <= max_frame_size && end <= buf.len() {
            let payload = &buf[FRAME_HEADER_LEN..end];
            if ty <= 1 {
                if raw.sid != 0 && (raw.flags & (FrameFlags::PADDED | (ty << 5))) == 0 {
                    if ty == 1 {
                        return Ok((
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
                    return Ok((Frame::Data { stream_id: raw.sid, end_stream: (raw.flags & FrameFlags::END_STREAM) != 0, data: payload, pad_len: 0 }, end));
                }
            } else if raw.w0 == 0x0000_0c04 && (raw.flags & FrameFlags::ACK) == 0 && raw.sid == 0 && (!VALIDATE_SETTINGS || payload.first_chunk::<12>().is_some_and(setting_ok_12)) {
                return Ok((Frame::Settings { ack: false, payload }, FRAME_HEADER_LEN + 12));
            } else if raw.w0 == 0x0000_0408
                && let Some(&b) = payload.first_chunk::<4>()
            {
                let inc = u32::from_be_bytes(b) & STREAM_ID_MASK;
                if inc != 0 {
                    return Ok((Frame::WindowUpdate { stream_id: raw.sid, increment: inc }, FRAME_HEADER_LEN + 4));
                }
            }
        }
    }
    parse_frame_slow(buf, max_frame_size, VALIDATE_SETTINGS)
}
/// Parses a single HTTP/2 frame from `buf`, enforcing `max_frame_size` and RFC 9113 / RFC 9218 framing rules.
#[inline(always)]
pub fn parse_frame(buf: &[u8], max_frame_size: u32) -> Result<(Frame<'_>, usize), H2Error> {
    parse_frame_buf::<true>(buf, max_frame_size)
}
#[cold]
#[inline(never)]
fn parse_frame_slow(buf: &[u8], max_frame_size: u32, validate_settings: bool) -> Result<(Frame<'_>, usize), H2Error> {
    let Some((hdr, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() else {
        return Err(H2Error::Incomplete);
    };
    parse_frame_slow_raw(decode_raw_header(hdr), rest, max_frame_size, validate_settings)
}
#[inline(always)]
pub(crate) fn parse_frame_for_conn_raw(raw: RawHeader, rest: &[u8], max_frame_size: u32) -> Result<(Frame<'_>, usize), H2Error> {
    if raw.w0 == 0x0000_0408
        && let Some(&b) = rest.first_chunk::<4>()
    {
        let inc = u32::from_be_bytes(b) & STREAM_ID_MASK;
        if inc != 0 {
            return Ok((Frame::WindowUpdate { stream_id: raw.sid, increment: inc }, FRAME_HEADER_LEN + 4));
        }
    } else if raw.w0 == 0x0000_0004 && (raw.flags & FrameFlags::ACK) != 0 && raw.sid == 0 {
        return Ok((Frame::Settings { ack: true, payload: &[] }, FRAME_HEADER_LEN));
    } else if raw.w0 == 0x0000_0c04 && (((raw.flags & FrameFlags::ACK) as u32) | raw.sid) == 0 && rest.len() >= 12 {
        return Ok((Frame::Settings { ack: false, payload: &rest[..12] }, FRAME_HEADER_LEN + 12));
    }
    parse_frame_slow_raw(raw, rest, max_frame_size, false)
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
#[inline]
fn encode_priority_opt(stream_id: u32, priority: Option<PrioritySpec>) -> Result<Option<[u8; 5]>, H2Error> {
    match priority {
        Some(p) => {
            ensure!(p.dependency != stream_id, H2Error::ProtocolError);
            Ok(Some(p.to_bytes()?))
        }
        None => Ok(None),
    }
}
#[inline]
fn build_padded_header(frame_type: FrameType, flags: u8, sid: u32, prefix: &[u8], body_len: usize, pad_len: u8) -> Result<([u8; 18], usize), H2Error> {
    let pad_overhead = if pad_len > 0 { 1 + pad_len as usize } else { 0 };
    let payload_len = prefix.len().checked_add(body_len).and_then(|n| n.checked_add(pad_overhead)).ok_or(H2Error::FrameSizeError)?;
    ensure!(payload_len <= MAX_MAX_FRAME_SIZE as usize, H2Error::FrameSizeError);
    let mut out = [0u8; 18];
    let Some((hdr_dst, tail)) = out.split_first_chunk_mut::<FRAME_HEADER_LEN>() else {
        return Err(H2Error::FrameSizeError);
    };
    FrameHeader { length: payload_len as u32, frame_type, flags: flags | flag_if!(pad_len > 0, FrameFlags::PADDED), stream_id: sid }.encode(hdr_dst)?;
    let mut n = 0usize;
    if pad_len > 0 {
        tail[0] = pad_len;
        n = 1;
    }
    if !prefix.is_empty() {
        tail[n..n + prefix.len()].copy_from_slice(prefix);
        n += prefix.len();
    }
    Ok((out, FRAME_HEADER_LEN + n))
}
#[inline]
pub(crate) fn encode_frame_inner(frame: &Frame<'_>, out: &mut dyn ByteSink) -> Result<(), H2Error> {
    FrameSegments::encode_frame(frame)?.write_unchecked(out)
}
#[inline(always)]
fn try_encode_frame_fast<S: ByteSink + ?Sized>(frame: &Frame<'_>, out: &mut S) -> Option<usize> {
    match *frame {
        Frame::Data { stream_id, end_stream, data, pad_len: 0 } if stream_id != 0 && stream_id <= STREAM_ID_MASK && data.len() <= MAX_MAX_FRAME_SIZE as usize => {
            let total = FRAME_HEADER_LEN + data.len();
            let dst = out.try_claim_slice(total)?;
            write_raw_header(dst, data.len() as u32, FrameType::Data.as_u8(), flag_if!(end_stream, FrameFlags::END_STREAM), stream_id);
            dst[FRAME_HEADER_LEN..].copy_from_slice(data);
            Some(total)
        }
        Frame::Headers { stream_id, end_stream, end_headers, priority: None, header_block, pad_len: 0 } if stream_id != 0 && stream_id <= STREAM_ID_MASK && header_block.len() <= MAX_MAX_FRAME_SIZE as usize => {
            let total = FRAME_HEADER_LEN + header_block.len();
            let dst = out.try_claim_slice(total)?;
            let flags = flag_if!(end_stream, FrameFlags::END_STREAM) | flag_if!(end_headers, FrameFlags::END_HEADERS);
            write_raw_header(dst, header_block.len() as u32, FrameType::Headers.as_u8(), flags, stream_id);
            dst[FRAME_HEADER_LEN..].copy_from_slice(header_block);
            Some(total)
        }
        Frame::WindowUpdate { stream_id, increment } if stream_id <= STREAM_ID_MASK && increment != 0 && increment <= MAX_WINDOW_SIZE => {
            let dst = out.try_claim_slice(13)?;
            write_raw_header(dst, 4, FrameType::WindowUpdate.as_u8(), 0, stream_id);
            dst[FRAME_HEADER_LEN..13].copy_from_slice(&increment.to_be_bytes());
            Some(13)
        }
        Frame::Ping { ack, opaque_data } => {
            let dst = out.try_claim_slice(17)?;
            write_raw_header(dst, 8, FrameType::Ping.as_u8(), flag_if!(ack, FrameFlags::ACK), 0);
            dst[FRAME_HEADER_LEN..17].copy_from_slice(&opaque_data);
            Some(17)
        }
        Frame::RstStream { stream_id, error_code } if stream_id != 0 && stream_id <= STREAM_ID_MASK => {
            let dst = out.try_claim_slice(13)?;
            write_raw_header(dst, 4, FrameType::RstStream.as_u8(), 0, stream_id);
            dst[FRAME_HEADER_LEN..13].copy_from_slice(&error_code.as_u32().to_be_bytes());
            Some(13)
        }
        Frame::Settings { ack: true, payload: [] } => {
            let dst = out.try_claim_slice(FRAME_HEADER_LEN)?;
            write_raw_header(dst, 0, FrameType::Settings.as_u8(), FrameFlags::ACK, 0);
            Some(FRAME_HEADER_LEN)
        }
        Frame::Continuation { stream_id, end_headers, header_block } if stream_id != 0 && stream_id <= STREAM_ID_MASK && header_block.len() <= MAX_MAX_FRAME_SIZE as usize => {
            let total = FRAME_HEADER_LEN + header_block.len();
            let dst = out.try_claim_slice(total)?;
            write_raw_header(dst, header_block.len() as u32, FrameType::Continuation.as_u8(), flag_if!(end_headers, FrameFlags::END_HEADERS), stream_id);
            dst[FRAME_HEADER_LEN..].copy_from_slice(header_block);
            Some(total)
        }
        _ => None,
    }
}
#[cold]
#[inline(never)]
fn encode_frame_dyn(frame: &Frame<'_>, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
    write_atomic(out, |out| encode_frame_inner(frame, out))
}
/// Encodes a [`Frame`] onto any [`ByteSink`], returning the number of bytes written.
#[inline(always)]
pub fn encode_frame(frame: &Frame<'_>, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
    if let Some(n) = try_encode_frame_fast(frame, out) {
        return Ok(n);
    }
    encode_frame_dyn(frame, &mut as_dyn_sink(out))
}
/// Transactionally encodes a batch of [`Frame`]s into any [`ByteSink`] with a single upfront capacity reservation, returning total bytes written.
#[inline]
pub fn encode_frames_batch(frames: &[Frame<'_>], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
    if frames.is_empty() {
        return Ok(0);
    }
    let mut est = 0usize;
    for f in frames {
        let plen = match *f {
            Frame::Data { data, pad_len, .. } => data.len() + if pad_len > 0 { 1 + pad_len as usize } else { 0 },
            Frame::Headers { header_block, priority, pad_len, .. } => header_block.len() + if priority.is_some() { 5 } else { 0 } + if pad_len > 0 { 1 + pad_len as usize } else { 0 },
            Frame::Priority { .. } => 5,
            Frame::RstStream { .. } | Frame::WindowUpdate { .. } => 4,
            Frame::Settings { payload, .. } | Frame::Origin { payload } | Frame::Unknown { payload, .. } => payload.len(),
            Frame::PushPromise { header_block, pad_len, .. } => 4 + header_block.len() + if pad_len > 0 { 1 + pad_len as usize } else { 0 },
            Frame::Ping { .. } => 8,
            Frame::GoAway { debug_data, .. } => 8 + debug_data.len(),
            Frame::Continuation { header_block, .. } => header_block.len(),
            Frame::AltSvc { origin, field_value, .. } => 2 + origin.len() + field_value.len(),
            Frame::PriorityUpdate { priority_field_value, .. } => 4 + priority_field_value.len(),
        };
        est = est.saturating_add(FRAME_HEADER_LEN).saturating_add(plen);
    }
    out.reserve(est);
    let start = out.len();
    for f in frames {
        if try_encode_frame_fast(f, out).is_none()
            && let Err(e) = encode_frame_inner(f, &mut as_dyn_sink(out))
        {
            out.truncate(start);
            return Err(e);
        }
    }
    Ok(out.len() - start)
}
/// Decodes all complete HTTP/2 frames from `buf` in a single tight pass, invoking `on_frame` for each decoded [`Frame`] and returning `(frames_decoded, bytes_consumed)`.
///
/// Stops cleanly when a partial trailing frame remains (`H2Error::Incomplete`), returning the count and bytes consumed for all complete frames decoded so far.
#[inline]
pub fn decode_frames_batch<'a>(buf: &'a [u8], max_frame_size: u32, mut on_frame: impl FnMut(Frame<'a>) -> Result<(), H2Error>) -> Result<(usize, usize), H2Error> {
    let (mut pos, mut count) = (0usize, 0usize);
    while pos + FRAME_HEADER_LEN <= buf.len() {
        let (frame, consumed) = match parse_frame_buf::<true>(&buf[pos..], max_frame_size) {
            Ok(v) => v,
            Err(H2Error::Incomplete) => break,
            Err(e) => return Err(e),
        };
        on_frame(frame)?;
        pos += consumed;
        count += 1;
    }
    Ok((count, pos))
}

static ZERO_PAD: marbhttp_header_secure::Aligned64<[u8; 255]> = marbhttp_header_secure::Aligned64([0u8; 255]);
/// Zero-copy vectored representation of an encoded HTTP/2 frame (`DATA`, `HEADERS`, or `CONTINUATION`).
///
/// Stores the 9-byte HTTP/2 frame header (plus optional padding length and 5-byte `PRIORITY` prefix)
/// inline on the stack while borrowing the caller's payload slice directly, avoiding intermediate copies.
/// Use [`Self::as_slices`] in `#![no_std]` environments or `as_io_slices` / `write_vectored_all`
/// with the `std` feature for scatter-gather I/O.
///
/// ```
/// use marbhttp_h2::frame::{encode_frame, Frame, FrameSegments};
///
/// let segs = FrameSegments::encode_data(1, true, b"zero-copy payload", 0).unwrap();
/// let mut vectored = Vec::new();
/// segs.for_each_slice(|s| vectored.extend_from_slice(s));
/// let mut contiguous = Vec::new();
/// encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"zero-copy payload", pad_len: 0 }, &mut contiguous).unwrap();
/// assert_eq!(vectored, contiguous);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameSegments<'a> {
    header_and_prefix: [u8; 18],
    header_len: u8,
    mid_payload: &'a [u8],
    payload: &'a [u8],
    pad_len: u8,
}

impl<'a> FrameSegments<'a> {
    /// Returns an empty [`FrameSegments`] carrying zero wire bytes (used for zero-window backpressure in [`crate::H2Connection::send_data_segments_partial`]).
    #[inline(always)]
    pub const fn empty() -> Self {
        Self { header_and_prefix: [0u8; 18], header_len: 0, mid_payload: &[], payload: &[], pad_len: 0 }
    }
    /// Returns `true` if this [`FrameSegments`] contains no wire bytes (e.g. from [`Self::empty`]).
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.wire_len() == 0
    }
    #[inline]
    fn build(frame_type: FrameType, flags: u8, stream_id: u32, prefix: &[u8], payload: &'a [u8], pad_len: u8) -> Result<Self, H2Error> {
        let (header_and_prefix, header_len) = build_padded_header(frame_type, flags, stream_id, prefix, payload.len(), pad_len)?;
        Ok(Self { header_and_prefix, header_len: header_len as u8, mid_payload: &[], payload, pad_len })
    }
    /// Encodes a `DATA` frame header and borrows `data` without copying payload bytes.
    #[inline]
    pub fn encode_data(stream_id: u32, end_stream: bool, data: &'a [u8], pad_len: u8) -> Result<Self, H2Error> {
        check_sid!(stream_id);
        Self::build(FrameType::Data, flag_if!(end_stream, FrameFlags::END_STREAM), stream_id, &[], data, pad_len)
    }
    /// Encodes a `HEADERS` frame header (and optional `PRIORITY` prefix) and borrows `header_block` without copying payload bytes.
    #[inline]
    pub fn encode_headers(stream_id: u32, end_stream: bool, end_headers: bool, priority: Option<PrioritySpec>, header_block: &'a [u8], pad_len: u8) -> Result<Self, H2Error> {
        check_sid!(stream_id);
        let pbuf = encode_priority_opt(stream_id, priority)?;
        let flags = flag_if!(end_stream, FrameFlags::END_STREAM) | flag_if!(end_headers, FrameFlags::END_HEADERS) | flag_if!(pbuf.is_some(), FrameFlags::PRIORITY);
        Self::build(FrameType::Headers, flags, stream_id, pbuf.as_ref().map_or(&[][..], |b| &b[..]), header_block, pad_len)
    }
    /// Encodes a `CONTINUATION` frame header and borrows `header_block` without copying payload bytes.
    #[inline]
    pub fn encode_continuation(stream_id: u32, end_headers: bool, header_block: &'a [u8]) -> Result<Self, H2Error> {
        check_sid!(stream_id);
        Self::build(FrameType::Continuation, flag_if!(end_headers, FrameFlags::END_HEADERS), stream_id, &[], header_block, 0)
    }
    /// Encodes a `WINDOW_UPDATE` control frame inline on the stack as zero-copy [`FrameSegments`].
    #[inline]
    pub fn encode_window_update(stream_id: u32, increment: u32) -> Result<Self, H2Error> {
        ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        Self::build(FrameType::WindowUpdate, 0, stream_id, &increment.to_be_bytes(), &[], 0)
    }
    /// Encodes a `PING` control frame (or `PING ACK`) inline on the stack as zero-copy [`FrameSegments`].
    #[inline]
    pub fn encode_ping(opaque_data: [u8; 8], ack: bool) -> Self {
        let mut header_and_prefix = [0u8; 18];
        header_and_prefix[2] = 8;
        header_and_prefix[3] = FrameType::Ping.as_u8();
        header_and_prefix[4] = flag_if!(ack, FrameFlags::ACK);
        header_and_prefix[9..17].copy_from_slice(&opaque_data);
        Self { header_and_prefix, header_len: 17, mid_payload: &[], payload: &[], pad_len: 0 }
    }
    /// Encodes an `RST_STREAM` control frame inline on the stack as zero-copy [`FrameSegments`].
    #[inline]
    pub fn encode_rst_stream(stream_id: u32, error_code: ErrorCode) -> Result<Self, H2Error> {
        check_sid!(stream_id);
        Self::build(FrameType::RstStream, 0, stream_id, &error_code.as_u32().to_be_bytes(), &[], 0)
    }
    /// Encodes an empty `SETTINGS ACK` control frame inline on the stack as zero-copy [`FrameSegments`].
    #[inline]
    pub const fn encode_settings_ack() -> Self {
        let mut header_and_prefix = [0u8; 18];
        header_and_prefix[3] = FrameType::Settings.as_u8();
        header_and_prefix[4] = FrameFlags::ACK;
        Self { header_and_prefix, header_len: 9, mid_payload: &[], payload: &[], pad_len: 0 }
    }
    /// Encodes a `PRIORITY` control frame inline on the stack as zero-copy [`FrameSegments`].
    #[inline]
    pub fn encode_priority(stream_id: u32, priority: PrioritySpec) -> Result<Self, H2Error> {
        check_sid!(stream_id);
        ensure!(priority.dependency != stream_id, H2Error::ProtocolError);
        Self::build(FrameType::Priority, 0, stream_id, &priority.to_bytes()?, &[], 0)
    }
    /// Encodes a `GOAWAY` control frame header + 8-byte prefix on the stack and borrows `debug_data` without copying.
    #[inline]
    pub fn encode_goaway(last_stream_id: u32, error_code: ErrorCode, debug_data: &'a [u8]) -> Result<Self, H2Error> {
        ensure!(last_stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        let (l, c) = (last_stream_id.to_be_bytes(), error_code.as_u32().to_be_bytes());
        Self::build(FrameType::GoAway, 0, 0, &[l[0], l[1], l[2], l[3], c[0], c[1], c[2], c[3]], debug_data, 0)
    }
    /// Encodes a `PUSH_PROMISE` frame header + promised stream ID prefix and borrows `header_block` without copying.
    #[inline]
    pub fn encode_push_promise(stream_id: u32, end_headers: bool, promised_stream_id: u32, header_block: &'a [u8], pad_len: u8) -> Result<Self, H2Error> {
        check_sid!(stream_id);
        ensure!(promised_stream_id != 0 && promised_stream_id <= STREAM_ID_MASK && (promised_stream_id & 1) == 0, H2Error::InvalidStreamId);
        Self::build(FrameType::PushPromise, flag_if!(end_headers, FrameFlags::END_HEADERS), stream_id, &promised_stream_id.to_be_bytes(), header_block, pad_len)
    }
    /// Encodes a `SETTINGS` frame header and borrows `payload` without copying.
    #[inline]
    pub fn encode_settings(ack: bool, payload: &'a [u8]) -> Result<Self, H2Error> {
        validate_settings_payload(ack, payload, true)?;
        Self::build(FrameType::Settings, flag_if!(ack, FrameFlags::ACK), 0, &[], payload, 0)
    }
    /// Encodes an RFC 9218 `PRIORITY_UPDATE` frame header + element ID prefix and borrows `priority_field_value` without copying.
    #[inline]
    pub fn encode_priority_update(push: bool, prioritized_element_id: u32, priority_field_value: &'a [u8]) -> Result<Self, H2Error> {
        ensure!(prioritized_element_id != 0 && prioritized_element_id <= STREAM_ID_MASK && ((prioritized_element_id & 1) == 0) == push, H2Error::InvalidStreamId);
        Self::build(if push { FrameType::PriorityUpdatePush } else { FrameType::PriorityUpdate }, 0, 0, &prioritized_element_id.to_be_bytes(), priority_field_value, 0)
    }
    /// Encodes a [`Frame`] into zero-copy [`FrameSegments`] without copying payload bytes.
    #[inline]
    pub fn encode_frame(frame: &Frame<'a>) -> Result<Self, H2Error> {
        match *frame {
            Frame::Data { stream_id, end_stream, data, pad_len } => Self::encode_data(stream_id, end_stream, data, pad_len),
            Frame::Headers { stream_id, end_stream, end_headers, priority, header_block, pad_len } => Self::encode_headers(stream_id, end_stream, end_headers, priority, header_block, pad_len),
            Frame::Priority { stream_id, priority } => Self::encode_priority(stream_id, priority),
            Frame::RstStream { stream_id, error_code } => Self::encode_rst_stream(stream_id, error_code),
            Frame::Settings { ack, payload } => Self::encode_settings(ack, payload),
            Frame::PushPromise { stream_id, end_headers, promised_stream_id, header_block, pad_len } => Self::encode_push_promise(stream_id, end_headers, promised_stream_id, header_block, pad_len),
            Frame::Ping { ack, opaque_data } => Ok(Self::encode_ping(opaque_data, ack)),
            Frame::GoAway { last_stream_id, error_code, debug_data } => Self::encode_goaway(last_stream_id, error_code, debug_data),
            Frame::WindowUpdate { stream_id, increment } => Self::encode_window_update(stream_id, increment),
            Frame::Continuation { stream_id, end_headers, header_block } => Self::encode_continuation(stream_id, end_headers, header_block),
            Frame::AltSvc { stream_id, origin, field_value } => {
                ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
                let olen = u16::try_from(origin.len()).map_err(|_| H2Error::FrameSizeError)?;
                let body_len = origin.len().checked_add(field_value.len()).ok_or(H2Error::FrameSizeError)?;
                let (header_and_prefix, header_len) = build_padded_header(FrameType::AltSvc, 0, stream_id, &olen.to_be_bytes(), body_len, 0)?;
                Ok(Self { header_and_prefix, header_len: header_len as u8, mid_payload: origin, payload: field_value, pad_len: 0 })
            }
            Frame::Origin { payload } => {
                OriginIter::new(payload).try_for_each(|e| e.map(|_| ()))?;
                Self::build(FrameType::Origin, 0, 0, &[], payload, 0)
            }
            Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => Self::encode_priority_update(push, prioritized_element_id, priority_field_value),
            Frame::Unknown { header, payload } => {
                ensure!(header.stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
                ensure!(header.length as usize == payload.len(), H2Error::FrameSizeError);
                Self::build(header.frame_type, header.flags, header.stream_id, &[], payload, 0)
            }
        }
    }
    pub_getters! {
        #[inline(always)] const wire_len(&self) -> usize => self.header_len as usize + self.mid_payload.len() + self.payload.len() + self.pad_len as usize,
            "Returns the total encoded wire length in bytes across all segments.";
        #[inline(always)] header_segment(&self) -> &[u8] => &self.header_and_prefix[..self.header_len as usize], "Returns the encoded 9-byte HTTP/2 frame header plus any pad-length/priority prefix bytes.";
        #[inline(always)] const payload_segment(&self) -> &'a [u8] => self.payload, "Returns the borrowed payload slice (`DATA` payload or HPACK header block fragment).";
        #[inline(always)] padding_segment(&self) -> &'static [u8] => &ZERO_PAD[..self.pad_len as usize], "Returns the trailing zero-padding slice (empty when `pad_len == 0`).";
    }
    /// Returns up to 3 non-empty wire segments and the active segment count (`0..=3`) for `#![no_std]` vectored output.
    #[inline]
    pub fn as_slices(&self) -> ([&[u8]; 3], usize) {
        let (mut out, mut count) = ([&[][..]; 3], 0usize);
        for s in [self.header_segment(), self.mid_payload, self.payload, self.padding_segment()] {
            if !s.is_empty() && count < 3 {
                out[count] = s;
                count += 1;
            }
        }
        (out, count)
    }
    /// Visits each non-empty wire segment in wire order without copying payload bytes.
    #[inline]
    pub fn for_each_slice(&self, mut f: impl FnMut(&[u8])) {
        let (slices, count) = self.as_slices();
        for s in &slices[..count] {
            f(s);
        }
    }
    #[inline(always)]
    fn copy_into_slice(&self, dst: &mut [u8]) {
        let hdr = self.header_segment();
        dst[..hdr.len()].copy_from_slice(hdr);
        let mut off = hdr.len();
        if !self.mid_payload.is_empty() {
            dst[off..off + self.mid_payload.len()].copy_from_slice(self.mid_payload);
            off += self.mid_payload.len();
        }
        if !self.payload.is_empty() {
            dst[off..off + self.payload.len()].copy_from_slice(self.payload);
            off += self.payload.len();
        }
        if self.pad_len > 0 {
            dst[off..off + self.pad_len as usize].fill(0);
        }
    }
    #[inline]
    pub(crate) fn write_unchecked(&self, out: &mut dyn ByteSink) -> Result<(), H2Error> {
        let total = self.wire_len();
        if let Some(dst) = out.try_claim_slice(total) {
            self.copy_into_slice(dst);
            return Ok(());
        }
        let hdr = self.header_segment();
        if !hdr.is_empty() {
            out.try_extend_from_slice(hdr)?;
        }
        if !self.mid_payload.is_empty() {
            out.try_extend_from_slice(self.mid_payload)?;
        }
        if !self.payload.is_empty() {
            out.try_extend_from_slice(self.payload)?;
        }
        if self.pad_len > 0 {
            out.try_extend_zeros(self.pad_len as usize)?;
        }
        Ok(())
    }
    /// Appends all segments transactionally into any [`ByteSink`], returning total bytes written.
    #[inline]
    pub fn write_to_sink<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, H2Error> {
        let total = self.wire_len();
        if let Some(dst) = out.try_claim_slice(total) {
            self.copy_into_slice(dst);
            return Ok(total);
        }
        write_atomic(&mut as_dyn_sink(out), |sink| self.write_unchecked(sink))
    }
    /// Returns up to 3 [`std::io::IoSlice`] entries and the active count (`0..=3`) for scatter-gather writes.
    #[cfg(feature = "std")]
    #[inline]
    pub fn as_io_slices(&self) -> ([std::io::IoSlice<'_>; 3], usize) {
        let (slices, count) = self.as_slices();
        ([std::io::IoSlice::new(slices[0]), std::io::IoSlice::new(slices[1]), std::io::IoSlice::new(slices[2])], count)
    }
    /// Returns the total encoded wire length in bytes across all frames in `batch`.
    #[inline]
    pub fn batch_wire_len(batch: &[Self]) -> usize {
        batch.iter().map(Self::wire_len).sum()
    }
    /// Visits every non-empty wire segment across all frames in `batch` in wire order without copying payload bytes.
    #[inline]
    pub fn for_each_batch_slice(batch: &[Self], mut f: impl FnMut(&[u8])) {
        for seg in batch {
            seg.for_each_slice(&mut f);
        }
    }
    #[cfg(feature = "std")]
    #[inline]
    fn write_batch_vectored_buf<const MAX_IOV: usize, W: std::io::Write + ?Sized>(batch: &[Self], writer: &mut W) -> std::io::Result<usize> {
        let mut io_buf = [std::io::IoSlice::new(&[]); MAX_IOV];
        let mut total_written = 0usize;
        let (mut fi, mut si, mut off) = (0usize, 0usize, 0usize);
        while fi < batch.len() {
            let mut n_io = 0usize;
            let mut chunk_bytes = 0usize;
            let (mut cfi, mut csi, mut coff) = (fi, si, off);
            while cfi < batch.len() && n_io < MAX_IOV {
                let (slices, count) = batch[cfi].as_slices();
                while csi < count && n_io < MAX_IOV {
                    let part = &slices[csi][coff..];
                    if !part.is_empty() {
                        io_buf[n_io] = std::io::IoSlice::new(part);
                        n_io += 1;
                        chunk_bytes += part.len();
                    }
                    csi += 1;
                    coff = 0;
                }
                if csi >= count {
                    cfi += 1;
                    csi = 0;
                }
            }
            if n_io == 0 {
                break;
            }
            match writer.write_vectored(&io_buf[..n_io]) {
                Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "failed to write whole vectored HTTP/2 frame batch")),
                Ok(mut written) => {
                    total_written += written;
                    if written == chunk_bytes {
                        (fi, si, off) = (cfi, csi, coff);
                        continue;
                    }
                    while written > 0 && fi < batch.len() {
                        let (slices, count) = batch[fi].as_slices();
                        while written > 0 && si < count {
                            let rem = slices[si].len() - off;
                            if written >= rem {
                                written -= rem;
                                si += 1;
                                off = 0;
                            } else {
                                off += written;
                                written = 0;
                            }
                        }
                        if si >= count {
                            fi += 1;
                            si = 0;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(total_written)
    }
    #[cfg(feature = "std")]
    #[cold]
    #[inline(never)]
    fn write_batch_vectored_large<W: std::io::Write + ?Sized>(batch: &[Self], writer: &mut W) -> std::io::Result<usize> {
        Self::write_batch_vectored_buf::<256, W>(batch, writer)
    }
    /// Writes all frames in `batch` to `writer` via coalesced [`std::io::Write::write_vectored`] calls (up to 256 `IoSlice`s per syscall), handling partial writes and `Interrupted`.
    #[cfg(feature = "std")]
    #[inline]
    pub fn write_batch_vectored_all<W: std::io::Write + ?Sized>(batch: &[Self], writer: &mut W) -> std::io::Result<usize> {
        if batch.len() <= 8 {
            Self::write_batch_vectored_buf::<24, W>(batch, writer)
        } else {
            Self::write_batch_vectored_large(batch, writer)
        }
    }
    /// Writes all segments to `writer` using [`std::io::Write::write_vectored`], handling partial writes and `Interrupted`.
    #[cfg(feature = "std")]
    #[inline]
    pub fn write_vectored_all<W: std::io::Write + ?Sized>(&self, writer: &mut W) -> std::io::Result<usize> {
        Self::write_batch_vectored_buf::<3, W>(core::slice::from_ref(self), writer)
    }
}
/// Convenience wrapper for [`FrameSegments::encode_data`].
#[inline]
pub fn encode_data_segments<'a>(stream_id: u32, end_stream: bool, data: &'a [u8], pad_len: u8) -> Result<FrameSegments<'a>, H2Error> {
    FrameSegments::encode_data(stream_id, end_stream, data, pad_len)
}
/// Convenience wrapper for [`FrameSegments::encode_headers`].
#[inline]
pub fn encode_headers_segments<'a>(stream_id: u32, end_stream: bool, end_headers: bool, priority: Option<PrioritySpec>, header_block: &'a [u8], pad_len: u8) -> Result<FrameSegments<'a>, H2Error> {
    FrameSegments::encode_headers(stream_id, end_stream, end_headers, priority, header_block, pad_len)
}
#[inline(never)]
pub(crate) fn encode_settings_parts_with_dyn(first: &[Setting], second: &[Setting], out: &mut dyn ByteSink, on_setting: &mut dyn FnMut(Setting) -> Result<(), H2Error>) -> Result<usize, H2Error> {
    let payload_len = first.len().checked_add(second.len()).and_then(|n| n.checked_mul(6)).ok_or(H2Error::FrameSizeError)?;
    ensure!(payload_len <= MAX_MAX_FRAME_SIZE as usize, H2Error::FrameSizeError);
    let total = FRAME_HEADER_LEN + payload_len;
    out.reserve(total);
    write_atomic(out, |out| {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        FrameHeader { length: payload_len as u32, frame_type: FrameType::Settings, flags: 0, stream_id: 0 }.encode(&mut hdr)?;
        if let Some(dst) = out.try_claim_slice(total) {
            dst[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
            let mut off = FRAME_HEADER_LEN;
            for &s in first.iter().chain(second) {
                on_setting(s)?;
                dst[off..off + 2].copy_from_slice(&s.id.as_u16().to_be_bytes());
                dst[off + 2..off + 6].copy_from_slice(&s.value.to_be_bytes());
                off += 6;
            }
            return Ok(());
        }
        out.try_extend_from_slice(&hdr)?;
        for &s in first.iter().chain(second) {
            on_setting(s)?;
            let (id, v) = (s.id.as_u16().to_be_bytes(), s.value.to_be_bytes());
            out.try_extend_from_slice(&[id[0], id[1], v[0], v[1], v[2], v[3]])?;
        }
        Ok(())
    })
}
/// Encodes a slice of [`Setting`] parameters into a `SETTINGS` frame on any [`ByteSink`].
#[inline(always)]
pub fn encode_settings(settings: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
    encode_settings_parts_with_dyn(settings, &[], &mut as_dyn_sink(out), &mut |s| s.validate())
}
#[inline(always)]
pub(crate) const fn map_capsule_err(e: capsule::CapsuleCodecError) -> H2Error {
    match e {
        capsule::CapsuleCodecError::Incomplete => H2Error::Incomplete,
        capsule::CapsuleCodecError::BufferTooSmall => H2Error::BufferTooSmall,
        _ => H2Error::CapsuleError,
    }
}
/// Decodes a single RFC 9297 §3.2 HTTP Capsule (`Type` VarInt + `Length` VarInt + `Value`) from `buf`.
#[inline]
pub fn decode_capsule(buf: &[u8], max_capsule_len: usize) -> Result<(Capsule<'_>, usize), H2Error> {
    capsule::decode_capsule(buf, max_capsule_len).map_err(map_capsule_err)
}
#[doc = "Encodes an RFC 9297 §3.2 [`Capsule`] directly into any [`ByteSink`] with zero intermediate heap allocations."]
#[inline]
pub fn encode_capsule<S: ByteSink + ?Sized>(capsule: &Capsule<'_>, out: &mut S) -> Result<usize, H2Error> {
    capsule::encode_capsule(capsule, &mut as_dyn_sink(out)).map_err(map_capsule_err)
}
marbhttp_header_secure::define_capsule_reader!(
    "Bounded streaming RFC 9297 §3.2 HTTP Capsule reader reassembling capsules across incremental HTTP/2 `DATA` slices.",
    "Verifies that no truncated trailing capsule bytes remain at stream end (`END_STREAM`), returning stream-scoped [`H2Error::CapsuleError`] if truncated.",
    "Feeds an incremental stream `DATA` slice, invoking `on_capsule` for each complete [`Capsule`] and returning the count decoded.",
    Capsule<'_>,
    H2Error,
    H2Error::CapsuleError,
    map_capsule_err,
    Capsule::from_raw
);
