//! HTTP/3 connection statistics snapshot ([`H3ConnectionStats`]) and opt-in
//! structured IETF `http3-16` qlog observer hooks ([`H3QlogEvent`], [`H3QlogObserver`]).
//!
//! ```
//! extern crate alloc;
//! use alloc::sync::Arc;
//! use core::sync::atomic::{AtomicUsize, Ordering};
//! use marbhttp_h3::{H3Config, H3Connection, H3QlogEvent, H3QlogObserver};
//!
//! struct CountingQlog(AtomicUsize);
//! impl H3QlogObserver for CountingQlog {
//!     fn on_event(&self, _event: H3QlogEvent) {
//!         self.0.fetch_add(1, Ordering::Relaxed);
//!     }
//! }
//!
//! let mut conn = H3Connection::new_established(H3Config::new());
//! let observer = Arc::new(CountingQlog(AtomicUsize::new(0)));
//! conn.set_qlog_observer(Some(observer.clone()));
//! let _ = conn.open_uni_stream(2, &[0x00]).unwrap();
//! assert!(observer.0.load(Ordering::Relaxed) >= 1);
//! assert_eq!(conn.stats().active_streams, 0);
//! ```

use crate::error::H3ErrorCode;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;

/// Compact snapshot of HTTP/3 connection counters exposed by [`crate::H3Connection::stats`]
/// and [`crate::H3TransportDriver::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct H3ConnectionStats {
    #[doc = "Total HTTP/3 frames encoded or sent."]
    pub frames_sent: u64,
    #[doc = "Total HTTP/3 frames parsed and processed from the peer."]
    pub frames_recv: u64,
    #[doc = "Total encoded `HEADERS` / `PUSH_PROMISE` field-section payload bytes sent."]
    pub headers_bytes_sent: u64,
    #[doc = "Total `HEADERS` / `PUSH_PROMISE` field-section payload bytes received."]
    pub headers_bytes_recv: u64,
    #[doc = "Total `DATA` frame payload bytes sent."]
    pub data_bytes_sent: u64,
    #[doc = "Total `DATA` frame payload bytes received."]
    pub data_bytes_recv: u64,
    #[doc = "Total QPACK encoder stream bytes sent."]
    pub qpack_encoder_bytes_sent: u64,
    #[doc = "Total QPACK encoder stream bytes received."]
    pub qpack_encoder_bytes_recv: u64,
    #[doc = "Total QPACK decoder stream bytes sent."]
    pub qpack_decoder_bytes_sent: u64,
    #[doc = "Total QPACK decoder stream bytes received."]
    pub qpack_decoder_bytes_recv: u64,
    #[doc = "Number of currently active bidirectional request streams."]
    pub active_streams: usize,
    #[doc = "Cumulative bidirectional request streams opened."]
    pub streams_opened: u64,
    #[doc = "Cumulative bidirectional request streams closed or reset."]
    pub streams_closed: u64,
    #[doc = "Total opt-in extension frames encoded or sent."]
    pub extension_frames_sent: u64,
    #[doc = "Total registered opt-in extension frames received."]
    pub extension_frames_recv: u64,
    #[doc = "Total registered custom/extension unidirectional streams opened (inbound and outbound)."]
    pub extension_uni_streams_opened: u64,
    #[doc = "Total HTTP/3 protocol, QPACK, or stream errors observed."]
    pub errors: u64,
}

/// Endpoint perspective for IETF `http3-16` qlog events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum H3QlogOwner {
    #[doc = "Event originated from the local HTTP/3 endpoint."]
    Local,
    #[doc = "Event originated from the remote peer."]
    Remote,
}

/// Structured HTTP/3 qlog event following IETF `http3-16` (`draft-ietf-quic-qlog-h3-events`) semantics.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum H3QlogEvent {
    #[doc = "HTTP/3 `SETTINGS` parameters applied or advertised (`http3:parameters_set`)."]
    ParametersSet {
        #[doc = "Whether these parameters are local or peer-advertised."]
        owner: H3QlogOwner,
        #[doc = "`SETTINGS_MAX_FIELD_SECTION_SIZE`, if set."]
        max_field_section_size: Option<u64>,
        #[doc = "`SETTINGS_QPACK_MAX_TABLE_CAPACITY`."]
        qpack_max_table_capacity: u64,
        #[doc = "`SETTINGS_QPACK_BLOCKED_STREAMS`."]
        qpack_blocked_streams: u64,
        #[doc = "Whether `SETTINGS_ENABLE_CONNECT_PROTOCOL` is enabled."]
        enable_connect_protocol: bool,
        #[doc = "Whether `SETTINGS_H3_DATAGRAM` is enabled."]
        h3_datagram: bool,
    },
    #[doc = "Unidirectional stream type assigned or decoded (`http3:stream_type_set`)."]
    StreamTypeSet {
        #[doc = "Whether this stream was opened locally or by the remote peer."]
        owner: H3QlogOwner,
        #[doc = "QUIC unidirectional stream ID."]
        stream_id: u64,
        #[doc = "Wire HTTP/3 unidirectional stream type identifier."]
        stream_type: u64,
    },
    #[doc = "HTTP/3 frame encoded for transmission (`http3:frame_created`)."]
    FrameCreated {
        #[doc = "QUIC stream ID carrying the frame."]
        stream_id: u64,
        #[doc = "Wire HTTP/3 frame type identifier."]
        frame_type: u64,
        #[doc = "Frame payload length in bytes."]
        length: u64,
    },
    #[doc = "HTTP/3 frame parsed from wire bytes (`http3:frame_parsed`)."]
    FrameParsed {
        #[doc = "QUIC stream ID carrying the frame."]
        stream_id: u64,
        #[doc = "Wire HTTP/3 frame type identifier."]
        frame_type: u64,
        #[doc = "Frame payload length in bytes."]
        length: u64,
    },
    #[doc = "QPACK encoder or decoder unidirectional stream state updated (`qpack:state_updated`)."]
    QpackStreamStateUpdated {
        #[doc = "Whether the update reflects local outbound or remote inbound QPACK stream bytes."]
        owner: H3QlogOwner,
        #[doc = "`true` for QPACK encoder stream (`0x02`), `false` for QPACK decoder stream (`0x03`)."]
        is_encoder: bool,
        #[doc = "Number of QPACK stream bytes processed or flushed."]
        bytes: usize,
        #[doc = "Current QPACK dynamic table insert count."]
        insert_count: u64,
        #[doc = "Current QPACK known received / acknowledged insert count."]
        known_received_count: u64,
    },
    #[doc = "HTTP/3 or QPACK error observed on the connection or a stream."]
    Error {
        #[doc = "Mapped RFC 9114 / RFC 9204 HTTP/3 error code."]
        code: H3ErrorCode,
        #[doc = "Associated QUIC stream ID, if stream-scoped."]
        stream_id: Option<u64>,
    },
}

/// Opt-in structured qlog observer callback for [`crate::H3Connection`] and [`crate::H3TransportDriver`].
///
/// Implementations are only invoked when an observer is explicitly attached; when disabled,
/// qlog emission is gated behind a single predicted-not-taken flag check and a `#[cold]` slow path.
pub trait H3QlogObserver: Send + Sync {
    #[doc = "Receives a structured [`H3QlogEvent`] emitted by the HTTP/3 state machine."]
    fn on_event(&self, event: H3QlogEvent);
}

#[derive(Clone)]
pub(crate) struct QlogHook(pub(crate) Arc<dyn H3QlogObserver>);

impl fmt::Debug for QlogHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QlogHook(..)")
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HotStats {
    pub(crate) frames_sent: u32,
    pub(crate) frames_recv: u32,
    pub(crate) headers_bytes_sent: u32,
    pub(crate) headers_bytes_recv: u32,
    pub(crate) data_bytes_sent: u32,
    pub(crate) data_bytes_recv: u32,
    pub(crate) streams_opened: u32,
    pub(crate) streams_closed: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ColdStats {
    pub(crate) hot_hi: [u32; 8],
    pub(crate) qpack_encoder_bytes_sent: u64,
    pub(crate) qpack_encoder_bytes_recv: u64,
    pub(crate) qpack_decoder_bytes_sent: u64,
    pub(crate) qpack_decoder_bytes_recv: u64,
    pub(crate) extension_frames_sent: u64,
    pub(crate) extension_frames_recv: u64,
    pub(crate) extension_uni_streams_opened: u64,
    pub(crate) errors: u64,
}

impl H3QlogOwner {
    #[doc = "Returns the IETF qlog lowercase perspective string (`\"local\"` or `\"remote\"`)."]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }
}

fn write_json_escaped(s: &str, out: &mut impl fmt::Write) -> fmt::Result {
    out.write_char('"')?;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        let esc = match ch {
            '"' => Some("\\\""),
            '\\' => Some("\\\\"),
            '\u{08}' => Some("\\b"),
            '\u{0c}' => Some("\\f"),
            '\n' => Some("\\n"),
            '\r' => Some("\\r"),
            '\t' => Some("\\t"),
            c if (c as u32) < 0x20 => None,
            _ => continue,
        };
        if start < idx {
            out.write_str(&s[start..idx])?;
        }
        if let Some(e) = esc {
            out.write_str(e)?;
        } else {
            write!(out, "\\u{:04x}", ch as u32)?;
        }
        start = idx + ch.len_utf8();
    }
    if start < s.len() {
        out.write_str(&s[start..])?;
    }
    out.write_char('"')
}

impl H3QlogEvent {
    #[doc = "Returns the IETF `http3-16` / `qpack` qlog event name string (e.g. `\"http3:frame_parsed\"`)."]
    #[inline]
    pub const fn event_name(&self) -> &'static str {
        match self {
            Self::ParametersSet { .. } => "http3:parameters_set",
            Self::StreamTypeSet { .. } => "http3:stream_type_set",
            Self::FrameCreated { .. } => "http3:frame_created",
            Self::FrameParsed { .. } => "http3:frame_parsed",
            Self::QpackStreamStateUpdated { .. } => "qpack:state_updated",
            Self::Error { .. } => "http3:error",
        }
    }
    #[doc = "Writes this event as a single RFC 7464 JSON-SEQ qlog record (`\\x1e{...}\\n`) with timestamp `time_ms` (in milliseconds) into `out`."]
    pub fn write_json_seq(&self, time_ms: u64, out: &mut impl fmt::Write) -> fmt::Result {
        write!(out, "\x1e{{\"time\":{time_ms},\"name\":\"{}\",\"data\":{{", self.event_name())?;
        match *self {
            Self::ParametersSet { owner, max_field_section_size, qpack_max_table_capacity, qpack_blocked_streams, enable_connect_protocol, h3_datagram } => {
                write!(out, "\"owner\":\"{}\",", owner.as_str())?;
                if let Some(max_hdr) = max_field_section_size {
                    write!(out, "\"max_field_section_size\":{max_hdr},")?;
                }
                write!(
                    out,
                    "\"qpack_max_table_capacity\":{qpack_max_table_capacity},\"qpack_blocked_streams\":{qpack_blocked_streams},\"enable_connect_protocol\":{enable_connect_protocol},\"h3_datagram\":{h3_datagram}"
                )?;
            }
            Self::StreamTypeSet { owner, stream_id, stream_type } => {
                write!(out, "\"owner\":\"{}\",\"stream_id\":{stream_id},\"stream_type\":{stream_type}", owner.as_str())?;
            }
            Self::FrameCreated { stream_id, frame_type, length } | Self::FrameParsed { stream_id, frame_type, length } => {
                write!(out, "\"stream_id\":{stream_id},\"frame_type\":{frame_type},\"length\":{length}")?;
            }
            Self::QpackStreamStateUpdated { owner, is_encoder, bytes, insert_count, known_received_count } => {
                write!(out, "\"owner\":\"{}\",\"is_encoder\":{is_encoder},\"bytes\":{bytes},\"insert_count\":{insert_count},\"known_received_count\":{known_received_count}", owner.as_str())?;
            }
            Self::Error { code, stream_id } => {
                write!(out, "\"error_code\":{}", code.as_u64())?;
                if let Some(sid) = stream_id {
                    write!(out, ",\"stream_id\":{sid}")?;
                }
            }
        }
        out.write_str("}}\n")
    }
    #[doc = "Serializes this event into a single RFC 7464 JSON-SEQ qlog record (`\\x1e{...}\\n`) with timestamp `time_ms` (in milliseconds)."]
    pub fn to_json_seq(&self, time_ms: u64) -> String {
        let mut s = String::with_capacity(128);
        let _ = self.write_json_seq(time_ms, &mut s);
        s
    }
}

/// Writes an IETF qlog JSON-SEQ file header record (`\x1e{...}\n`) declaring `qlog_format: "JSON-SEQ"`,
/// `qlog_version: "0.4"`, `title`, `vantage_point`, and the `http3-16` event schema into `out`.
pub fn write_qlog_json_seq_header(title: &str, vantage_point: &str, out: &mut impl fmt::Write) -> fmt::Result {
    out.write_str("\x1e{\"qlog_format\":\"JSON-SEQ\",\"qlog_version\":\"0.4\",\"title\":")?;
    write_json_escaped(title, out)?;
    out.write_str(",\"trace\":{\"vantage_point\":{\"type\":")?;
    write_json_escaped(vantage_point, out)?;
    out.write_str("},\"event_schemas\":[\"urn:ietf:params:qlog:events:http3-16\"]}}\n")
}

/// Formats an IETF qlog JSON-SEQ file header record (`\x1e{...}\n`) as a [`String`].
pub fn qlog_json_seq_header(title: &str, vantage_point: &str) -> String {
    let mut s = String::with_capacity(160 + title.len() + vantage_point.len());
    let _ = write_qlog_json_seq_header(title, vantage_point, &mut s);
    s
}

/// In-memory [`H3QlogObserver`] that records HTTP/3 qlog events directly in IETF JSON-SEQ (`\x1e...\n`) format.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct H3QlogJsonSeqCollector {
    start: std::time::Instant,
    state: std::sync::Mutex<(String, usize)>,
}

#[cfg(feature = "std")]
impl H3QlogJsonSeqCollector {
    #[doc = "Creates a new JSON-SEQ qlog collector pre-populated with the RFC 7464 qlog file header record."]
    pub fn new(title: &str, vantage_point: &str) -> Self {
        Self { start: std::time::Instant::now(), state: std::sync::Mutex::new((qlog_json_seq_header(title, vantage_point), 0)) }
    }
    #[doc = "Returns the number of qlog events recorded so far (excluding the initial header record)."]
    pub fn event_count(&self) -> usize {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).1
    }
    #[doc = "Returns a cloned snapshot of the accumulated JSON-SEQ qlog document."]
    pub fn snapshot(&self) -> String {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).0.clone()
    }
    #[doc = "Drains and returns the accumulated JSON-SEQ records, leaving an empty buffer for incremental flushing."]
    pub fn take(&self) -> String {
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        core::mem::take(&mut guard.0)
    }
}

#[cfg(feature = "std")]
impl H3QlogObserver for H3QlogJsonSeqCollector {
    fn on_event(&self, event: H3QlogEvent) {
        let elapsed_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = event.write_json_seq(elapsed_ms, &mut guard.0);
        guard.1 = guard.1.saturating_add(1);
    }
}
