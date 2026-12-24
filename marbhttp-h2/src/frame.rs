//! RFC 9113 HTTP/2 connection preface, zero-copy frame parser/encoder, and RFC 9218 priority parser.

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
/// Bitmask of `SettingId` values (`0..=9`) that enforce range constraints (`0x2`, `0x4`, `0x5`, `0x8`, `0x9`).
const SETTING_CONSTRAINED_MASK: u32 = (1 << 2) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 9);

#[derive(Clone, Copy)]
struct RawHeader {
    length: u32,
    ty: u8,
    flags: u8,
    sid_ne: u32,
}

#[inline(always)]
fn decode_raw_header(hdr: &[u8; FRAME_HEADER_LEN]) -> RawHeader {
    let w0 = u32::from_be_bytes(*hdr.first_chunk::<4>().unwrap());
    let sid_ne = u32::from_ne_bytes(*hdr.last_chunk::<4>().unwrap()) & SID_MASK_NE;
    RawHeader { length: w0 >> 8, ty: hdr[3], flags: hdr[4], sid_ne }
}

#[inline(always)]
fn setting_entry_ok(entry: &[u8; 6]) -> bool {
    let id = u16::from_be_bytes([entry[0], entry[1]]);
    if id >= 10 || ((SETTING_CONSTRAINED_MASK >> id) & 1) == 0 {
        return true;
    }
    if id == 0x4 {
        (entry[2] & 0x80) == 0
    } else if id == 0x5 {
        entry[2] == 0 && (entry[3] != 0 || entry[4] >= 0x40)
    } else {
        (u32::from_ne_bytes([entry[2], entry[3], entry[4], entry[5]]) & u32::from_be(!1u32)) == 0
    }
}

#[inline(always)]
fn settings_fast_ok(flags: u8, payload: &[u8]) -> bool {
    match payload.len() {
        0 => true,
        6 if (flags & FrameFlags::ACK) == 0 => payload.first_chunk::<6>().is_some_and(setting_entry_ok),
        12 if (flags & FrameFlags::ACK) == 0 => match (payload.first_chunk::<6>(), payload.last_chunk::<6>()) {
            (Some(e0), Some(e1)) => setting_entry_ok(e0) && setting_entry_ok(e1),
            _ => false,
        },
        _ => false,
    }
}

#[inline(always)]
const fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Verifies the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface.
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
pub fn write_client_preface(out: &mut impl ByteSink) -> Result<usize, H2Error> {
    out.try_extend_from_slice(CLIENT_PREFACE)?;
    Ok(CLIENT_PREFACE.len())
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
    ($($name:ident => $flag:expr, $doc:literal;)*) => {
        $(#[doc = $doc] #[inline(always)] pub const fn $name(&self) -> bool { (self.flags & $flag) != 0 })*
    };
}

impl FrameHeader {
    /// Decodes a 9-byte HTTP/2 frame header from the start of `buf`.
    #[inline(always)]
    pub fn decode(buf: &[u8]) -> Result<Self, H2Error> {
        let hdr = buf.first_chunk::<FRAME_HEADER_LEN>().ok_or(H2Error::Incomplete)?;
        let raw = decode_raw_header(hdr);
        Ok(Self { length: raw.length, frame_type: FrameType::from_u8(raw.ty), flags: raw.flags, stream_id: u32::from_be(raw.sid_ne) })
    }

    /// Encodes this 9-byte frame header into `dst`.
    #[inline(always)]
    pub fn encode(&self, dst: &mut [u8; FRAME_HEADER_LEN]) -> Result<(), H2Error> {
        ensure!(self.length <= MAX_MAX_FRAME_SIZE, H2Error::FrameSizeError);
        ensure!(self.stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        let sid = self.stream_id.to_be_bytes();
        *dst = [(self.length >> 16) as u8, (self.length >> 8) as u8, self.length as u8, self.frame_type.as_u8(), self.flags, sid[0], sid[1], sid[2], sid[3]];
        Ok(())
    }

    /// Appends the encoded 9-byte frame header to any [`ByteSink`].
    #[inline]
    pub fn encode_into(&self, out: &mut impl ByteSink) -> Result<(), H2Error> {
        let mut buf = [0u8; FRAME_HEADER_LEN];
        self.encode(&mut buf)?;
        out.try_extend_from_slice(&buf)?;
        Ok(())
    }

    /// Appends the encoded 9-byte frame header to `out` (backwards-compatible alias for [`Self::encode_into`]).
    #[inline]
    pub fn encode_to_vec(&self, out: &mut impl ByteSink) -> Result<(), H2Error> {
        self.encode_into(out)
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

doc_struct! {
    /// Parsed RFC 9218 §4 Extensible Priority parameters (`u` urgency and `i` incremental).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct StreamPriority {
        urgency: u8 => "Urgency level in `0..=7` (`0` = highest, default `3`).";
        incremental: bool => "Whether responses can be processed incrementally (default `false`).";
    }
}

impl_default!(StreamPriority => Self { urgency: 3, incremental: false });

impl StreamPriority {
    /// Parses an RFC 9218 §4 Structured Fields `Priority` field value (e.g. `b"u=1, i"`),
    /// ignoring unknown parameters and invalid/out-of-range values per RFC 9218 §4.
    #[inline]
    pub fn parse(field_value: &[u8]) -> Self {
        let mut prio = Self::default();
        for member in field_value.split(|&b| b == b',') {
            let trimmed = trim_ows(member);
            if trimmed.is_empty() {
                continue;
            }
            // Strip optional RFC 8941 member parameters (`;foo=bar`).
            let core = trimmed.split(|&b| b == b';').next().map_or(b"".as_slice(), trim_ows);
            if let Some(eq) = core.iter().position(|&b| b == b'=') {
                let (key, val) = (trim_ows(&core[..eq]), trim_ows(&core[eq + 1..]));
                match key {
                    b"u" if val.len() == 1 && (b'0'..=b'7').contains(&val[0]) => prio.urgency = val[0] - b'0',
                    b"i" if val == b"?1" => prio.incremental = true,
                    b"i" if val == b"?0" => prio.incremental = false,
                    _ => {}
                }
            } else if core == b"i" {
                prio.incremental = true;
            }
        }
        prio
    }

    /// Encodes this [`StreamPriority`] as an RFC 9218 §4 Structured Fields value into `out`.
    ///
    /// Omits default fields (`u=3`, `i=?0`) so the default priority encodes as 0 bytes.
    #[inline]
    pub fn encode(&self, out: &mut impl ByteSink) -> Result<usize, H2Error> {
        let u = self.urgency.min(7);
        let mut buf = [0u8; 6];
        let len = match (u != 3, self.incremental) {
            (false, false) => 0,
            (true, false) => {
                buf[..3].copy_from_slice(&[b'u', b'=', b'0' + u]);
                3
            }
            (false, true) => {
                buf[0] = b'i';
                1
            }
            (true, true) => {
                buf[..6].copy_from_slice(&[b'u', b'=', b'0' + u, b',', b' ', b'i']);
                6
            }
        };
        if len > 0 {
            out.try_extend_from_slice(&buf[..len])?;
        }
        Ok(len)
    }
}

#[inline]
fn trim_ows(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|b| !matches!(*b, b' ' | b'\t')).unwrap_or(s.len());
    let end = s[start..].iter().rposition(|b| !matches!(*b, b' ' | b'\t')).map_or(start, |i| start + i + 1);
    &s[start..end]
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

impl Setting {
    /// Validates this setting's value according to RFC 9113 §6.5.2, RFC 8441 §3, and RFC 9218 §5.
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
        let (c, rest) = self.payload.split_first_chunk::<6>()?;
        self.payload = rest;
        let s = Setting { id: SettingId::from_u16(u16::from_be_bytes([c[0], c[1]])), value: be_u32(&c[2..6]) };
        Some(s.validate().map(|()| s))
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

#[inline]
fn strip_padding(payload: &[u8], padded: bool) -> Result<(&[u8], u8), H2Error> {
    if !padded {
        return Ok((payload, 0));
    }
    let (&pad_len, rest) = payload.split_first().ok_or(H2Error::InvalidPadding)?;
    ensure!((pad_len as usize) < payload.len(), H2Error::InvalidPadding);
    Ok((&rest[..rest.len() - pad_len as usize], pad_len))
}

const SLOW_ERR_INVALID_STREAM_ID: u64 = 1;
const SLOW_ERR_FRAME_SIZE: u64 = 2;
const SLOW_ERR_PROTOCOL: u64 = 3;
const SLOW_ERR_INVALID_PADDING: u64 = 4;
const SLOW_ERR_FLOW_CONTROL: u64 = 5;
const SLOW_ERR_WINDOW_OVERFLOW: u64 = 6;

#[inline(always)]
const fn slow_ok(a: u32, b: u32, slice_start: u8, pad_len: u8) -> (u64, u64) {
    ((a as u64) | ((b as u64) << 32), ((slice_start as u64) << 8) | ((pad_len as u64) << 16))
}

#[inline(always)]
const fn slow_err_to_h2(code: u64) -> H2Error {
    match code {
        SLOW_ERR_INVALID_STREAM_ID => H2Error::InvalidStreamId,
        SLOW_ERR_FRAME_SIZE => H2Error::FrameSizeError,
        SLOW_ERR_PROTOCOL => H2Error::ProtocolError,
        SLOW_ERR_INVALID_PADDING => H2Error::InvalidPadding,
        SLOW_ERR_FLOW_CONTROL => H2Error::FlowControlError,
        _ => H2Error::WindowOverflow,
    }
}

/// Parses a single HTTP/2 frame from `buf`, enforcing `max_frame_size` and RFC 9113 / RFC 9218 framing rules.
#[inline(always)]
pub fn parse_frame(buf: &[u8], max_frame_size: u32) -> Result<(Frame<'_>, usize), H2Error> {
    let Some((hdr_bytes, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() else {
        return Err(H2Error::Incomplete);
    };
    let raw = decode_raw_header(hdr_bytes);
    if raw.length > max_frame_size {
        return Err(H2Error::FrameSizeError);
    }
    let len = raw.length as usize;
    let Some(payload) = rest.get(..len) else {
        return Err(H2Error::Incomplete);
    };
    let total = FRAME_HEADER_LEN + len;
    if raw.ty <= 1 {
        let bad_flags = FrameFlags::PADDED | (raw.ty << 5);
        if raw.sid_ne != 0 && (raw.flags & bad_flags) == 0 {
            let stream_id = u32::from_be(raw.sid_ne);
            let end_stream = (raw.flags & FrameFlags::END_STREAM) != 0;
            return if raw.ty == 0 {
                Ok((Frame::Data { stream_id, end_stream, data: payload, pad_len: 0 }, total))
            } else {
                Ok((Frame::Headers { stream_id, end_stream, end_headers: (raw.flags & FrameFlags::END_HEADERS) != 0, priority: None, header_block: payload, pad_len: 0 }, total))
            };
        }
    } else if raw.ty == 0x8 {
        if let Ok(arr) = <&[u8; 4]>::try_from(payload) {
            let increment = u32::from_be_bytes(*arr) & STREAM_ID_MASK;
            if increment != 0 {
                return Ok((Frame::WindowUpdate { stream_id: u32::from_be(raw.sid_ne), increment }, total));
            }
        }
    } else if raw.ty == 0x4 && raw.sid_ne == 0 && settings_fast_ok(raw.flags, payload) {
        return Ok((Frame::Settings { ack: (raw.flags & FrameFlags::ACK) != 0, payload }, total));
    }
    let (ab, meta) = validate_frame_slow(hdr_bytes, payload);
    let err_code = meta & 0xFF;
    if err_code != 0 {
        return Err(slow_err_to_h2(err_code));
    }
    let (a, b) = (ab as u32, (ab >> 32) as u32);
    let (slice_start, pad_len) = (((meta >> 8) & 0xFF) as usize, ((meta >> 16) & 0xFF) as u8);
    let sid = u32::from_be(raw.sid_ne);
    let end = payload.len().saturating_sub(pad_len as usize);
    let body = payload.get(slice_start..end).unwrap_or(&[]);
    let frame = match raw.ty {
        0x0 => Frame::Data { stream_id: sid, end_stream: (raw.flags & FrameFlags::END_STREAM) != 0, data: body, pad_len },
        0x1 => Frame::Headers {
            stream_id: sid,
            end_stream: (raw.flags & FrameFlags::END_STREAM) != 0,
            end_headers: (raw.flags & FrameFlags::END_HEADERS) != 0,
            priority: if (raw.flags & FrameFlags::PRIORITY) != 0 { Some(PrioritySpec { exclusive: (b & 0x100) != 0, dependency: a, weight: b as u8 }) } else { None },
            header_block: body,
            pad_len,
        },
        0x2 => Frame::Priority { stream_id: sid, priority: PrioritySpec { exclusive: (b & 0x100) != 0, dependency: a, weight: b as u8 } },
        0x3 => Frame::RstStream { stream_id: sid, error_code: ErrorCode::from_u32(a) },
        0x4 => Frame::Settings { ack: (raw.flags & FrameFlags::ACK) != 0, payload },
        0x5 => Frame::PushPromise { stream_id: sid, end_headers: (raw.flags & FrameFlags::END_HEADERS) != 0, promised_stream_id: a, header_block: body, pad_len },
        0x6 => {
            let (p0, p1) = (a.to_ne_bytes(), b.to_ne_bytes());
            Frame::Ping { ack: (raw.flags & FrameFlags::ACK) != 0, opaque_data: [p0[0], p0[1], p0[2], p0[3], p1[0], p1[1], p1[2], p1[3]] }
        }
        0x7 => Frame::GoAway { last_stream_id: a, error_code: ErrorCode::from_u32(b), debug_data: body },
        0x8 => Frame::WindowUpdate { stream_id: sid, increment: a },
        0x9 => Frame::Continuation { stream_id: sid, end_headers: (raw.flags & FrameFlags::END_HEADERS) != 0, header_block: payload },
        0x10 | 0x11 => Frame::PriorityUpdate { push: raw.ty == 0x11, prioritized_element_id: a, priority_field_value: body },
        _ => Frame::Unknown { header: FrameHeader { length: raw.length, frame_type: FrameType::from_u8(raw.ty), flags: raw.flags, stream_id: sid }, payload },
    };
    Ok((frame, total))
}

#[cold]
#[inline(never)]
fn validate_frame_slow(hdr_bytes: &[u8; FRAME_HEADER_LEN], payload: &[u8]) -> (u64, u64) {
    let raw = decode_raw_header(hdr_bytes);
    let sid = u32::from_be(raw.sid_ne);
    let flags = raw.flags;
    let res: Result<(u64, u64), H2Error> = match FrameType::from_u8(raw.ty) {
        FrameType::Data => {
            if sid == 0 {
                Err(H2Error::InvalidStreamId)
            } else {
                let padded = (flags & FrameFlags::PADDED) != 0;
                strip_padding(payload, padded).map(|(_, pad_len)| slow_ok(0, 0, u8::from(padded), pad_len))
            }
        }
        FrameType::Headers => (|| {
            ensure!(sid != 0, H2Error::InvalidStreamId);
            let padded = (flags & FrameFlags::PADDED) != 0;
            let (body, pad_len) = strip_padding(payload, padded)?;
            let mut slice_start = u8::from(padded);
            let (mut a, mut b) = (0, 0);
            if (flags & FrameFlags::PRIORITY) != 0 {
                let p = PrioritySpec::decode(body)?;
                ensure!(p.dependency != sid, H2Error::ProtocolError);
                slice_start += 5;
                a = p.dependency;
                b = u32::from(p.weight) | if p.exclusive { 0x100 } else { 0 };
            }
            Ok(slow_ok(a, b, slice_start, pad_len))
        })(),
        FrameType::Priority => (|| {
            ensure!(sid != 0, H2Error::InvalidStreamId);
            ensure!(payload.len() == 5, H2Error::FrameSizeError);
            let p = PrioritySpec::decode(payload)?;
            ensure!(p.dependency != sid, H2Error::ProtocolError);
            Ok(slow_ok(p.dependency, u32::from(p.weight) | if p.exclusive { 0x100 } else { 0 }, 0, 0))
        })(),
        FrameType::RstStream => (|| {
            ensure!(sid != 0, H2Error::InvalidStreamId);
            ensure!(payload.len() == 4, H2Error::FrameSizeError);
            Ok(slow_ok(be_u32(payload), 0, 0, 0))
        })(),
        FrameType::Settings => (|| {
            ensure!(sid == 0, H2Error::InvalidStreamId);
            let ack = (flags & FrameFlags::ACK) != 0;
            ensure!((ack && payload.is_empty()) || (!ack && payload.len().is_multiple_of(6)), H2Error::FrameSizeError);
            SettingsIter::new(payload).try_for_each(|s| s.map(|_| ()))?;
            Ok(slow_ok(0, 0, 0, 0))
        })(),
        FrameType::PushPromise => (|| {
            ensure!(sid != 0, H2Error::InvalidStreamId);
            let padded = (flags & FrameFlags::PADDED) != 0;
            let (body, pad_len) = strip_padding(payload, padded)?;
            ensure!(body.len() >= 4, H2Error::FrameSizeError);
            let promised_stream_id = be_u32(body) & STREAM_ID_MASK;
            ensure!(promised_stream_id != 0 && (promised_stream_id & 1) == 0, H2Error::InvalidStreamId);
            Ok(slow_ok(promised_stream_id, 0, u8::from(padded) + 4, pad_len))
        })(),
        FrameType::Ping => (|| {
            ensure!(sid == 0, H2Error::InvalidStreamId);
            let Ok(arr) = <&[u8; 8]>::try_from(payload) else {
                return Err(H2Error::FrameSizeError);
            };
            Ok(slow_ok(u32::from_ne_bytes([arr[0], arr[1], arr[2], arr[3]]), u32::from_ne_bytes([arr[4], arr[5], arr[6], arr[7]]), 0, 0))
        })(),
        FrameType::GoAway => (|| {
            ensure!(sid == 0, H2Error::InvalidStreamId);
            ensure!(payload.len() >= 8, H2Error::FrameSizeError);
            Ok(slow_ok(be_u32(payload) & STREAM_ID_MASK, be_u32(&payload[4..8]), 8, 0))
        })(),
        FrameType::WindowUpdate => (|| {
            ensure!(payload.len() == 4, H2Error::FrameSizeError);
            let increment = be_u32(payload) & STREAM_ID_MASK;
            ensure!(increment != 0, H2Error::WindowOverflow);
            Ok(slow_ok(increment, 0, 0, 0))
        })(),
        FrameType::Continuation => {
            if sid == 0 {
                Err(H2Error::InvalidStreamId)
            } else {
                Ok(slow_ok(0, 0, 0, 0))
            }
        }
        FrameType::PriorityUpdate | FrameType::PriorityUpdatePush => (|| {
            ensure!(sid == 0, H2Error::InvalidStreamId);
            ensure!(payload.len() >= 4, H2Error::FrameSizeError);
            let prioritized_element_id = be_u32(payload) & STREAM_ID_MASK;
            let push = raw.ty == 0x11;
            ensure!(prioritized_element_id != 0 && ((prioritized_element_id & 1) == 0) == push, H2Error::InvalidStreamId);
            Ok(slow_ok(prioritized_element_id, 0, 4, 0))
        })(),
        FrameType::Unknown(_) => Ok(slow_ok(0, 0, 0, 0)),
    };
    match res {
        Ok(pair) => pair,
        Err(H2Error::InvalidStreamId) => (0, SLOW_ERR_INVALID_STREAM_ID),
        Err(H2Error::FrameSizeError) => (0, SLOW_ERR_FRAME_SIZE),
        Err(H2Error::ProtocolError) => (0, SLOW_ERR_PROTOCOL),
        Err(H2Error::InvalidPadding) => (0, SLOW_ERR_INVALID_PADDING),
        Err(H2Error::FlowControlError) => (0, SLOW_ERR_FLOW_CONTROL),
        Err(_) => (0, SLOW_ERR_WINDOW_OVERFLOW),
    }
}

#[inline]
fn write_hdr(len: usize, frame_type: FrameType, flags: u8, stream_id: u32, out: &mut impl ByteSink) -> Result<(), H2Error> {
    FrameHeader { length: u32::try_from(len).map_err(|_| H2Error::FrameSizeError)?, frame_type, flags, stream_id }.encode_into(out)
}

#[inline(always)]
fn write_small<const N: usize>(frame_type: FrameType, flags: u8, sid: u32, body: &[u8; N], out: &mut impl ByteSink) -> Result<(), H2Error> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    FrameHeader { length: N as u32, frame_type, flags, stream_id: sid }.encode(&mut hdr)?;
    let mut buf = [0u8; 24];
    buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
    buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + N].copy_from_slice(body);
    out.try_extend_from_slice(&buf[..FRAME_HEADER_LEN + N])?;
    Ok(())
}

#[inline]
fn write_simple(frame_type: FrameType, flags: u8, sid: u32, body: &[u8], out: &mut impl ByteSink) -> Result<(), H2Error> {
    out.reserve(FRAME_HEADER_LEN + body.len());
    write_hdr(body.len(), frame_type, flags, sid, out)?;
    out.try_extend_from_slice(body)?;
    Ok(())
}

#[inline]
fn write_padded(frame_type: FrameType, flags: u8, sid: u32, prefix: &[u8], body: &[u8], pad_len: u8, out: &mut impl ByteSink) -> Result<(), H2Error> {
    let payload_len = prefix.len() + body.len() + if pad_len > 0 { 1 + pad_len as usize } else { 0 };
    out.reserve(FRAME_HEADER_LEN + payload_len);
    write_hdr(payload_len, frame_type, flags | flag_if!(pad_len > 0, FrameFlags::PADDED), sid, out)?;
    if pad_len > 0 {
        out.try_push(pad_len)?;
    }
    out.try_extend_from_slice(prefix)?;
    out.try_extend_from_slice(body)?;
    if pad_len > 0 {
        out.try_extend_zeros(pad_len as usize)?;
    }
    Ok(())
}

/// Encodes a [`Frame`] onto any [`ByteSink`], returning the number of bytes written.
pub fn encode_frame(frame: &Frame<'_>, out: &mut impl ByteSink) -> Result<usize, H2Error> {
    tx_write!(
        out,
        match *frame {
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
                let flags = flag_if!(end_stream, FrameFlags::END_STREAM) | flag_if!(end_headers, FrameFlags::END_HEADERS) | flag_if!(pbuf.is_some(), FrameFlags::PRIORITY);
                write_padded(FrameType::Headers, flags, stream_id, pbuf.as_ref().map_or(&[][..], |b| &b[..]), header_block, pad_len, out)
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
                ensure!((ack && payload.is_empty()) || (!ack && payload.len().is_multiple_of(6)), H2Error::FrameSizeError);
                write_simple(FrameType::Settings, flag_if!(ack, FrameFlags::ACK), 0, payload, out)
            }
            Frame::PushPromise { stream_id, end_headers, promised_stream_id, header_block, pad_len } => {
                check_sid!(stream_id);
                ensure!(promised_stream_id != 0 && promised_stream_id <= STREAM_ID_MASK && (promised_stream_id & 1) == 0, H2Error::InvalidStreamId);
                write_padded(FrameType::PushPromise, flag_if!(end_headers, FrameFlags::END_HEADERS), stream_id, &promised_stream_id.to_be_bytes(), header_block, pad_len, out)
            }
            Frame::Ping { ack, opaque_data } => write_small(FrameType::Ping, flag_if!(ack, FrameFlags::ACK), 0, &opaque_data, out),
            Frame::GoAway { last_stream_id, error_code, debug_data } => {
                ensure!(last_stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
                out.reserve(FRAME_HEADER_LEN + 8 + debug_data.len());
                write_hdr(8 + debug_data.len(), FrameType::GoAway, 0, 0, out)
                    .and_then(|()| out.try_extend_from_slice(&last_stream_id.to_be_bytes()).map_err(H2Error::from))
                    .and_then(|()| out.try_extend_from_slice(&error_code.as_u32().to_be_bytes()).map_err(H2Error::from))
                    .and_then(|()| out.try_extend_from_slice(debug_data).map_err(H2Error::from))
            }
            Frame::WindowUpdate { stream_id, increment } => {
                ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
                ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
                write_small(FrameType::WindowUpdate, 0, stream_id, &increment.to_be_bytes(), out)
            }
            Frame::Continuation { stream_id, end_headers, header_block } => {
                check_sid!(stream_id);
                write_simple(FrameType::Continuation, flag_if!(end_headers, FrameFlags::END_HEADERS), stream_id, header_block, out)
            }
            Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => {
                ensure!(prioritized_element_id != 0 && prioritized_element_id <= STREAM_ID_MASK && ((prioritized_element_id & 1) == 0) == push, H2Error::InvalidStreamId);
                let ft = if push { FrameType::PriorityUpdatePush } else { FrameType::PriorityUpdate };
                out.reserve(FRAME_HEADER_LEN + 4 + priority_field_value.len());
                write_hdr(4 + priority_field_value.len(), ft, 0, 0, out)
                    .and_then(|()| out.try_extend_from_slice(&prioritized_element_id.to_be_bytes()).map_err(H2Error::from))
                    .and_then(|()| out.try_extend_from_slice(priority_field_value).map_err(H2Error::from))
            }
            Frame::Unknown { header, payload } => {
                ensure!(header.length as usize == payload.len(), H2Error::FrameSizeError);
                out.reserve(FRAME_HEADER_LEN + payload.len());
                header.encode_into(out).and_then(|()| out.try_extend_from_slice(payload).map_err(H2Error::from))
            }
        }
    )
}

/// Encodes a slice of [`Setting`] parameters into a `SETTINGS` frame on any [`ByteSink`].
pub fn encode_settings(settings: &[Setting], out: &mut impl ByteSink) -> Result<usize, H2Error> {
    settings.iter().try_for_each(Setting::validate)?;
    let payload_len = settings.len() * 6;
    out.reserve(FRAME_HEADER_LEN + payload_len);
    tx_write!(
        out,
        write_hdr(payload_len, FrameType::Settings, 0, 0, out).and_then(|()| {
            for s in settings {
                let (id, val) = (s.id.as_u16().to_be_bytes(), s.value.to_be_bytes());
                out.try_extend_from_slice(&[id[0], id[1], val[0], val[1], val[2], val[3]])?;
            }
            Ok(())
        })
    )
}
