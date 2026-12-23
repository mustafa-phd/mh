//! Zero-dependency QUIC transport integration trait (`QuicTransport`) and driver
//! for plugging `marbhttp-h3` into `tokio-quiche`, `quiche`, or custom QUIC stacks.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::conn::{H3Connection, H3Event, H3Role};
use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{encode_h3_frame, H3Frame, UniStreamType};
use crate::qpack::QpackEncoder;

const FRAME_HEADER_OVERHEAD: usize = 16;

doc_enum! {
    /// Stream-level transport event delivered from a QUIC implementation into [`H3TransportDriver`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TransportEvent<'a> {
        "Bytes received on a peer-initiated unidirectional stream (`stream_id % 4 == 2` for server, `3` for client)." => UniStreamData { "QUIC unidirectional stream ID." => stream_id: u64, "Payload bytes read from the QUIC stream." => data: &'a [u8], "Whether the stream reached `FIN`." => fin: bool };
        "Peer-initiated unidirectional stream was closed or reset." => UniStreamClosed { "QUIC unidirectional stream ID." => stream_id: u64 };
        "Bytes received on a client-initiated bidirectional stream (`stream_id % 4 == 0`)." => BidiStreamData { "QUIC bidirectional stream ID." => stream_id: u64, "Payload bytes read from the QUIC stream." => data: &'a [u8], "Whether the stream reached `FIN`." => fin: bool };
        "Peer reset a bidirectional stream with an HTTP/3 error code." => BidiStreamReset { "QUIC bidirectional stream ID." => stream_id: u64, "HTTP/3 error code reported by peer." => error_code: H3ErrorCode };
    }
}

/// Zero-dependency abstraction over a QUIC transport (e.g. `tokio-quiche`, `quiche`, or in-memory mock).
pub trait QuicTransport {
    /// Transport-specific I/O error type.
    type Error;
    /// Writes `data` to a local unidirectional QUIC stream (e.g. Control or QPACK Decoder stream).
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error>;
    /// Writes `data` to a bidirectional QUIC stream, optionally setting `FIN`.
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error>;
    /// Closes the QUIC connection with an HTTP/3 application error code and reason phrase.
    fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error>;
    /// Resets a bidirectional QUIC stream with an HTTP/3 application error code (optional, no-op by default).
    fn reset_stream(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// High-level driver that routes [`TransportEvent`]s from any [`QuicTransport`] into an [`H3Connection`]
/// with bounded unidirectional tracking, fragmented frame/instruction reassembly, and send helpers.
#[derive(Clone, Debug)]
pub struct H3TransportDriver {
    conn: H3Connection,
    unknown_uni_streams: BTreeSet<u64>,
    pending_uni_types: BTreeMap<u64, ([u8; 8], u8)>,
    control_buf: Vec<u8>,
    qpack_enc_buf: Vec<u8>,
    qpack_dec_buf: Vec<u8>,
    bidi_bufs: BTreeMap<u64, Vec<u8>>,
    pending_decoder_out: Vec<u8>,
    local_control_stream_id: Option<u64>,
    local_qpack_decoder_stream_id: Option<u64>,
    resp_encoder: QpackEncoder,
}

impl H3TransportDriver {
    /// Wraps an [`H3Connection`] in a transport driver.
    pub fn new(conn: H3Connection) -> Self {
        Self {
            conn,
            unknown_uni_streams: BTreeSet::new(),
            pending_uni_types: BTreeMap::new(),
            control_buf: Vec::new(),
            qpack_enc_buf: Vec::new(),
            qpack_dec_buf: Vec::new(),
            bidi_bufs: BTreeMap::new(),
            pending_decoder_out: Vec::new(),
            local_control_stream_id: None,
            local_qpack_decoder_stream_id: None,
            resp_encoder: QpackEncoder::new(0, true),
        }
    }
    pub_getters! {
        "Returns a shared reference to the underlying [`H3Connection`]." => pub const fn connection(&self) -> &H3Connection { &self.conn };
        "Returns the configured local Control stream ID, if set." => pub const fn local_control_stream_id(&self) -> Option<u64> { self.local_control_stream_id };
    }
    pub_getters! {
        "Returns the number of currently tracked non-critical/pending unidirectional streams." => pub fn tracked_uni_stream_count(&self) -> usize { self.unknown_uni_streams.len() + self.pending_uni_types.len() };
        "Internal frame buffer limit." => fn max_frame_buf(&self) -> usize { self.conn.config().max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD) };
        "Internal QPACK buffer limit." => fn max_qpack_buf(&self) -> usize { self.conn.config().qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD) };
        "Internal known uni stream lookup." => fn known_uni_type(&self, stream_id: u64) -> Option<UniStreamType> {
            let sid = Some(stream_id);
            if self.conn.control_stream_id() == sid { Some(UniStreamType::Control) }
            else if self.conn.qpack_encoder_stream_id() == sid { Some(UniStreamType::QpackEncoder) }
            else if self.conn.qpack_decoder_stream_id() == sid { Some(UniStreamType::QpackDecoder) }
            else if self.unknown_uni_streams.contains(&stream_id) { Some(UniStreamType::Unknown(0)) }
            else { None }
        };
    }
    pub_getters! {
        "Sets the local Control unidirectional stream ID used to send `SETTINGS` and `GOAWAY`." => pub fn set_local_control_stream(&mut self, stream_id: u64) { self.local_control_stream_id = Some(stream_id); };
        "Sets the local QPACK decoder unidirectional stream ID used to flush `SectionAck` / `StreamCancellation`." => pub fn set_local_qpack_decoder_stream(&mut self, stream_id: u64) { self.local_qpack_decoder_stream_id = Some(stream_id); };
        "Returns a mutable reference to the underlying [`H3Connection`]." => pub fn connection_mut(&mut self) -> &mut H3Connection { &mut self.conn };
        "Releases buffered bytes and connection state for a reset bidirectional request stream." => pub fn reset_bidi_stream(&mut self, stream_id: u64) { self.bidi_bufs.remove(&stream_id); self.conn.reset_request_stream(stream_id); };
    }

    fn flush_decoder_out<T: QuicTransport>(&mut self, transport: &mut T) {
        let ack = self.conn.take_decoder_stream_bytes();
        if !ack.is_empty() {
            self.pending_decoder_out.extend_from_slice(&ack);
        }
        if let (false, Some(id)) = (self.pending_decoder_out.is_empty(), self.local_qpack_decoder_stream_id) {
            if let Ok(written) = transport.send_uni_stream(id, &self.pending_decoder_out) {
                if written >= self.pending_decoder_out.len() {
                    self.pending_decoder_out.clear();
                } else if written > 0 {
                    self.pending_decoder_out.drain(..written);
                }
            }
        }
    }

    fn drain_buffered<F: FnMut(&[u8]) -> (usize, Option<H3Error>)>(buf: &mut Vec<u8>, data: &[u8], max_buf: usize, mut drain: F) -> Result<(), H3Error> {
        if buf.is_empty() {
            let (pos, err) = drain(data);
            let rem = &data[pos..];
            if err.is_none() && !rem.is_empty() {
                bail_if!(rem.len() > max_buf, H3Error::FrameTooLarge);
                buf.extend_from_slice(rem);
            }
            return err.map_or(Ok(()), Err);
        }
        if buf.len().saturating_add(data.len()) > max_buf {
            buf.clear();
            return Err(H3Error::FrameTooLarge);
        }
        buf.extend_from_slice(data);
        let (pos, err) = drain(buf);
        if pos == buf.len() {
            buf.clear();
        } else if pos > 0 {
            buf.drain(..pos);
        }
        err.map_or(Ok(()), Err)
    }

    fn feed_control_chunk<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, data: &[u8], on_event: &mut F) -> Result<(), H3Error> {
        let (max_buf, mut buf) = (self.max_frame_buf(), core::mem::take(&mut self.control_buf));
        let res = Self::drain_buffered(&mut buf, data, max_buf, |slice| {
            let mut pos = 0;
            while pos < slice.len() {
                match self.conn.feed_control_frame(&slice[pos..]) {
                    Ok((ev, n)) => {
                        on_event(ev, &self.conn);
                        pos += n;
                    }
                    Err(H3Error::Incomplete) => return (pos, None),
                    Err(e) => return (pos, Some(e)),
                }
            }
            (pos, None)
        });
        self.control_buf = buf;
        res
    }

    fn feed_qpack_stream(is_encoder: bool, conn: &mut H3Connection, buf: &mut Vec<u8>, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
        Self::drain_buffered(buf, data, max_buf, |s| {
            let r = if is_encoder { conn.feed_qpack_encoder_stream(s) } else { conn.feed_qpack_decoder_stream(s) };
            match r {
                Ok(n) => (n, None),
                Err(e) => (0, Some(e)),
            }
        })
    }

    fn handle_uni_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        let (ty, pos) = if let Some(ty) = self.known_uni_type(stream_id) {
            (ty, 0)
        } else {
            let pending = self.pending_uni_types.remove(&stream_id);
            if pending.is_none() && data.is_empty() {
                return Ok(());
            }
            let (mut hdr, prev_len) = pending.unwrap_or(([0u8; 8], 0));
            let take = data.len().min(8 - prev_len as usize);
            hdr[prev_len as usize..prev_len as usize + take].copy_from_slice(&data[..take]);
            let total = prev_len as usize + take;
            match self.conn.open_uni_stream(stream_id, &hdr[..total]) {
                Ok((ty, consumed)) => {
                    if !ty.is_critical() && !fin {
                        bail_if!(pending.is_none() && self.tracked_uni_stream_count() >= self.conn.config().max_uni_streams, H3Error::MaxConcurrentStreamsExceeded);
                        self.unknown_uni_streams.insert(stream_id);
                    }
                    (ty, consumed.saturating_sub(prev_len as usize))
                }
                Err(H3Error::Incomplete) if !fin => {
                    bail_if!(pending.is_none() && self.tracked_uni_stream_count() >= self.conn.config().max_uni_streams, H3Error::MaxConcurrentStreamsExceeded);
                    self.pending_uni_types.insert(stream_id, (hdr, total as u8));
                    return Ok(());
                }
                Err(H3Error::Incomplete) => return Err(H3Error::FrameError),
                Err(e) => return Err(e),
            }
        };

        let rem = &data[pos..];
        if !rem.is_empty() {
            match ty {
                UniStreamType::Control => self.feed_control_chunk(rem, on_event)?,
                UniStreamType::QpackEncoder => {
                    let max_buf = self.max_qpack_buf();
                    Self::feed_qpack_stream(true, &mut self.conn, &mut self.qpack_enc_buf, rem, max_buf)?;
                    while let Some(res) = self.conn.poll_unblocked() {
                        on_event(res?, &self.conn);
                    }
                }
                UniStreamType::QpackDecoder => {
                    let max_buf = self.max_qpack_buf();
                    Self::feed_qpack_stream(false, &mut self.conn, &mut self.qpack_dec_buf, rem, max_buf)?;
                }
                UniStreamType::Push | UniStreamType::Unknown(_) => {}
            }
        }
        if fin {
            self.conn.close_uni_stream(stream_id)?;
            self.unknown_uni_streams.remove(&stream_id);
            self.pending_uni_types.remove(&stream_id);
        }
        Ok(())
    }

    fn drain_bidi<F: FnMut(H3Event<'_>, &H3Connection)>(conn: &mut H3Connection, stream_id: u64, slice: &[u8], fin: bool, on_event: &mut F) -> Result<usize, H3Error> {
        let mut pos = 0;
        while pos < slice.len() {
            match conn.feed_request_frame(stream_id, &slice[pos..], fin) {
                Ok((ev, n)) => {
                    on_event(ev, conn);
                    pos += n;
                }
                Err(H3Error::Incomplete) => return Ok(pos),
                Err(e) => return Err(e),
            }
        }
        Ok(pos)
    }

    fn handle_bidi_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        let max_buf = self.max_frame_buf();
        if let Some(mut buf) = self.bidi_bufs.remove(&stream_id) {
            if buf.len().saturating_add(data.len()) > max_buf {
                self.conn.reset_request_stream(stream_id);
                return Err(H3Error::FrameTooLarge);
            }
            buf.extend_from_slice(data);
            let pos = match Self::drain_bidi(&mut self.conn, stream_id, &buf, fin, on_event) {
                Ok(p) => p,
                Err(e) => {
                    self.conn.reset_request_stream(stream_id);
                    return Err(e);
                }
            };
            if pos < buf.len() {
                if fin {
                    self.conn.reset_request_stream(stream_id);
                    return Err(H3Error::FrameError);
                }
                if pos > 0 {
                    buf.drain(..pos);
                }
                self.bidi_bufs.insert(stream_id, buf);
            } else if fin && data.is_empty() && buf.is_empty() {
                self.conn.finish_request_stream(stream_id)?;
            }
            return Ok(());
        }
        let pos = Self::drain_bidi(&mut self.conn, stream_id, data, fin, on_event)?;
        let rem = &data[pos..];
        if !rem.is_empty() {
            if fin {
                self.conn.reset_request_stream(stream_id);
                return Err(H3Error::FrameError);
            }
            bail_if!(rem.len() > max_buf, H3Error::FrameTooLarge);
            bail_if!(self.conn.active_stream_count() + self.bidi_bufs.len() >= self.conn.config().max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded);
            self.bidi_bufs.insert(stream_id, rem.to_vec());
        } else if data.is_empty() && fin {
            self.conn.finish_request_stream(stream_id)?;
        }
        Ok(())
    }

    /// Processes a [`TransportEvent`], invoking `on_event` for every decoded [`H3Event`]
    /// and flushing any generated QPACK decoder instructions to `transport`.
    pub fn process_event<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, event: TransportEvent<'_>, mut on_event: F) -> Result<(), H3Error> {
        match event {
            TransportEvent::UniStreamClosed { stream_id } => {
                self.conn.close_uni_stream(stream_id)?;
                self.unknown_uni_streams.remove(&stream_id);
                self.pending_uni_types.remove(&stream_id);
            }
            TransportEvent::UniStreamData { stream_id, data, fin } => {
                self.handle_uni_data(stream_id, data, fin, &mut on_event)?;
                self.flush_decoder_out(transport);
            }
            TransportEvent::BidiStreamData { stream_id, data, fin } => {
                self.handle_bidi_data(stream_id, data, fin, &mut on_event)?;
                self.flush_decoder_out(transport);
            }
            TransportEvent::BidiStreamReset { stream_id, error_code } => {
                self.bidi_bufs.remove(&stream_id);
                let ev = self.conn.on_stream_reset(stream_id, error_code);
                on_event(ev, &self.conn);
                self.flush_decoder_out(transport);
            }
        }
        Ok(())
    }

    /// Opens the local HTTP/3 Control unidirectional stream (`stream_id`) and sends the initial `SETTINGS` frame.
    pub fn open_local_control_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64) -> Result<usize, H3Error> {
        let mut wire = Vec::with_capacity(32);
        self.conn.encode_local_control_stream(&mut wire)?;
        self.local_control_stream_id = Some(stream_id);
        transport.send_uni_stream(stream_id, &wire).map_err(|_| H3Error::ConnectionClosed)
    }

    /// Sends a graceful `GOAWAY` frame on the local Control stream, enforcing monotonic IDs.
    pub fn send_goaway<T: QuicTransport>(&mut self, transport: &mut T, id: u64) -> Result<usize, H3Error> {
        let ctrl_id = self.local_control_stream_id.ok_or(H3Error::IdError)?;
        let mut wire = Vec::with_capacity(16);
        self.conn.encode_goaway(id, &mut wire)?;
        transport.send_uni_stream(ctrl_id, &wire).map_err(|_| H3Error::ConnectionClosed)
    }

    fn check_bidi_send(&self, stream_id: u64, check_client_req: bool, headers: Option<&[(&[u8], &[u8])]>) -> Result<(), H3Error> {
        bail_if!(self.conn.lifecycle().is_closed(), H3Error::ConnectionClosed);
        bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
        if check_client_req {
            bail_if!(self.conn.peer_goaway_id().is_some_and(|gid| stream_id >= gid), H3Error::IdError);
            bail_if!(!self.conn.peer_enable_connect_protocol() && headers.is_some_and(|h| h.iter().any(|&(k, _)| k == b":protocol")), H3Error::InvalidPseudoHeader);
        }
        Ok(())
    }

    /// Encodes and sends a `HEADERS` frame on bidirectional `stream_id`.
    pub fn send_headers<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, H3Error> {
        self.check_bidi_send(stream_id, self.conn.role() == H3Role::Client, Some(headers))?;
        self.send_headers_and_body(transport, stream_id, headers, None, fin)
    }

    /// Encodes an HTTP/3 request (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id`,
    /// enforcing peer `GOAWAY` and RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL` for `:protocol`.
    pub fn send_request<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        self.check_bidi_send(stream_id, true, Some(headers))?;
        self.send_headers_and_body(transport, stream_id, headers, body, fin)
    }

    /// Encodes an HTTP/3 response (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id`.
    pub fn send_response<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        self.check_bidi_send(stream_id, false, None)?;
        self.send_headers_and_body(transport, stream_id, headers, body, fin)
    }

    fn send_headers_and_body<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        let mut field_section = Vec::new();
        self.resp_encoder.encode_field_section(headers, &mut field_section, None);
        let mut wire = Vec::with_capacity(field_section.len() + body.map_or(0, <[u8]>::len) + 16);
        encode_h3_frame(&H3Frame::Headers { encoded_field_section: &field_section }, &mut wire)?;
        if let Some(payload) = body.filter(|p| !p.is_empty()) {
            encode_h3_frame(&H3Frame::Data { payload }, &mut wire)?;
        }
        transport.send_bidi_stream(stream_id, &wire, fin).map_err(|_| H3Error::ConnectionClosed)
    }

    /// Sends a streaming `DATA` frame chunk on `stream_id` (or empty `FIN` if `payload` is empty and `fin == true`).
    pub fn send_data<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.check_bidi_send(stream_id, false, None)?;
        if payload.is_empty() {
            return transport.send_bidi_stream(stream_id, &[], fin).map_err(|_| H3Error::ConnectionClosed);
        }
        let mut wire = Vec::with_capacity(payload.len() + 16);
        encode_h3_frame(&H3Frame::Data { payload }, &mut wire)?;
        transport.send_bidi_stream(stream_id, &wire, fin).map_err(|_| H3Error::ConnectionClosed)
    }

    /// Sends a trailing `HEADERS` frame on `stream_id` with `FIN = true`.
    pub fn send_trailers<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, trailers: &[(&[u8], &[u8])]) -> Result<usize, H3Error> {
        self.check_bidi_send(stream_id, false, None)?;
        self.send_headers_and_body(transport, stream_id, trailers, None, true)
    }

    /// Resets `stream_id` locally and notifies `transport` with `error_code`, flushing any QPACK cancellation.
    pub fn reset_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, error_code: H3ErrorCode) -> Result<(), H3Error> {
        self.reset_bidi_stream(stream_id);
        self.flush_decoder_out(transport);
        transport.reset_stream(stream_id, error_code).map_err(|_| H3Error::ConnectionClosed)
    }
}
