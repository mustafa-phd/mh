//! Zero-dependency QUIC transport integration trait (`QuicTransport`) and driver
//! for plugging `marbhttp-h3` into `tokio-quiche`, `quiche`, or custom QUIC stacks.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::conn::{H3Connection, H3Event, H3Role};
use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{encode_h3_datagram, H3FrameHeader, H3FrameType, UniStreamType};
use crate::qpack::IndexingMode;
use crate::quic::{ConnectionCloseFrame, QuicPacketHeader};

const FRAME_HEADER_OVERHEAD: usize = 16;
const MAX_QPACK_DECODER_BUF: usize = 1024;

#[derive(Clone, Debug, Default)]
struct CursorBuf {
    buf: Vec<u8>,
    pos: usize,
}

impl CursorBuf {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.buf[self.pos..]
    }
    #[inline]
    fn len(&self) -> usize {
        self.buf.len() - self.pos
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }
    #[inline]
    fn clear(&mut self) {
        self.buf.clear();
        self.pos = 0;
    }
    #[inline]
    fn compact(&mut self) {
        if self.pos > 0 {
            let rem = self.len();
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(rem);
            self.pos = 0;
        }
    }
    #[inline]
    fn consume(&mut self, n: usize) {
        self.pos = self.pos.saturating_add(n).min(self.buf.len());
        if self.pos == self.buf.len() {
            self.clear();
        } else if self.pos >= 4096 && self.pos * 2 >= self.buf.len() {
            self.compact();
        }
    }
    #[inline]
    fn append(&mut self, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
        if self.len().saturating_add(data.len()) > max_buf {
            self.clear();
            return Err(H3Error::FrameTooLarge);
        }
        if self.pos > 0 && self.buf.len().saturating_add(data.len()) > max_buf {
            self.compact();
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
struct BidiStreamState {
    buf: CursorBuf,
    remaining_data: u64,
    pending_fin: bool,
}

doc_enum! {
    /// Stream- and connection-level transport event delivered from a QUIC implementation into [`H3TransportDriver`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TransportEvent<'a> {
        "Bytes received on a peer-initiated unidirectional stream (`stream_id % 4 == 2` for server, `3` for client)." => UniStreamData { "QUIC unidirectional stream ID." => stream_id: u64, "Payload bytes read from the QUIC stream." => data: &'a [u8], "Whether the stream reached `FIN`." => fin: bool };
        "Peer-initiated unidirectional stream was closed or reset." => UniStreamClosed { "QUIC unidirectional stream ID." => stream_id: u64 };
        "Bytes received on a client-initiated bidirectional stream (`stream_id % 4 == 0`)." => BidiStreamData { "QUIC bidirectional stream ID." => stream_id: u64, "Payload bytes read from the QUIC stream." => data: &'a [u8], "Whether the stream reached `FIN`." => fin: bool };
        "Peer reset a bidirectional stream with an HTTP/3 error code." => BidiStreamReset { "QUIC bidirectional stream ID." => stream_id: u64, "HTTP/3 error code reported by peer." => error_code: H3ErrorCode };
        "Incoming RFC 9297 HTTP/3 Datagram payload from a QUIC `DATAGRAM` frame." => Datagram { "Raw HTTP/3 datagram bytes (quarter stream ID + payload)." => data: &'a [u8] };
        "TLS 1.3 ALPN negotiated during the QUIC handshake." => HandshakeAlpn { "Negotiated ALPN token (must be `b\"h3\"`)." => alpn: &'a [u8] };
        "QUIC TLS 1.3 handshake confirmed (transitions lifecycle to `1-RTT`)." => HandshakeConfirmed;
        "Peer IP address validated (lifts RFC 9000 §8.1 3x anti-amplification limit)." => AddressValidated;
        "Incoming QUIC `0-RTT` early-data packet header." => ZeroRttPacket { "Parsed QUIC `0-RTT` Long Header." => header: QuicPacketHeader<'a> };
        "Incoming QUIC `CONNECTION_CLOSE` frame." => ConnectionClose { "Parsed transport or application close frame." => frame: ConnectionCloseFrame<'a> };
        "Verified QUIC Stateless Reset received from peer." => StatelessReset;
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
    /// Sends an RFC 9221 / RFC 9297 QUIC `DATAGRAM` frame payload (optional, no-op by default).
    fn send_datagram(&mut self, _data: &[u8]) -> Result<usize, Self::Error> {
        Ok(0)
    }
}

/// High-level driver that routes [`TransportEvent`]s from any [`QuicTransport`] into an [`H3Connection`]
/// with bounded unidirectional tracking, incremental `DATA` streaming, fragmented reassembly, and zero-copy buffer reuse.
#[derive(Clone, Debug)]
pub struct H3TransportDriver {
    conn: H3Connection,
    unknown_uni_streams: BTreeSet<u64>,
    pending_uni_types: BTreeMap<u64, ([u8; 8], u8)>,
    control_buf: CursorBuf,
    qpack_enc_buf: CursorBuf,
    qpack_dec_buf: CursorBuf,
    bidi_streams: BTreeMap<u64, BidiStreamState>,
    pending_decoder_out: CursorBuf,
    tx_wire_buf: Vec<u8>,
    tx_enc_buf: Vec<u8>,
    local_control_stream_id: Option<u64>,
    local_qpack_encoder_stream_id: Option<u64>,
    local_qpack_encoder_opened: bool,
    local_qpack_decoder_stream_id: Option<u64>,
    local_qpack_decoder_opened: bool,
}

impl H3TransportDriver {
    /// Wraps an [`H3Connection`] in a transport driver.
    pub fn new(conn: H3Connection) -> Self {
        Self {
            conn,
            unknown_uni_streams: BTreeSet::new(),
            pending_uni_types: BTreeMap::new(),
            control_buf: CursorBuf::default(),
            qpack_enc_buf: CursorBuf::default(),
            qpack_dec_buf: CursorBuf::default(),
            bidi_streams: BTreeMap::new(),
            pending_decoder_out: CursorBuf::default(),
            tx_wire_buf: Vec::new(),
            tx_enc_buf: Vec::new(),
            local_control_stream_id: None,
            local_qpack_encoder_stream_id: None,
            local_qpack_encoder_opened: false,
            local_qpack_decoder_stream_id: None,
            local_qpack_decoder_opened: false,
        }
    }
    pub_getters! {
        "Returns a shared reference to the underlying [`H3Connection`]." => pub const fn connection(&self) -> &H3Connection { &self.conn };
        "Returns the configured local Control stream ID, if set." => pub const fn local_control_stream_id(&self) -> Option<u64> { self.local_control_stream_id };
        "Returns the configured local QPACK encoder stream ID, if set." => pub const fn local_qpack_encoder_stream_id(&self) -> Option<u64> { self.local_qpack_encoder_stream_id };
        "Returns the configured local QPACK decoder stream ID, if set." => pub const fn local_qpack_decoder_stream_id(&self) -> Option<u64> { self.local_qpack_decoder_stream_id };
    }
    pub_getters! {
        "Returns the number of currently tracked non-critical/pending unidirectional streams." => pub fn tracked_uni_stream_count(&self) -> usize { self.unknown_uni_streams.len() + self.pending_uni_types.len() };
        "Internal frame buffer limit." => fn max_frame_buf(&self) -> usize { self.conn.config().max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD) };
        "Internal QPACK encoder buffer limit." => fn max_qpack_buf(&self) -> usize { self.conn.config().qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD) };
        "Internal unstarted buffered bidi stream count (avoids double-counting active streams)." => fn unstarted_bidi_count(&self) -> usize { self.bidi_streams.keys().filter(|&&id| !self.conn.has_active_stream(id)).count() };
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
        "Sets the local Control unidirectional stream ID used to send `SETTINGS`, `GOAWAY`, and `PRIORITY_UPDATE`." => pub fn set_local_control_stream(&mut self, stream_id: u64) { self.local_control_stream_id = Some(stream_id); };
        "Sets the local QPACK encoder unidirectional stream ID used to flush dynamic table instructions." => pub fn set_local_qpack_encoder_stream(&mut self, stream_id: u64) { if self.local_qpack_encoder_stream_id != Some(stream_id) { self.local_qpack_encoder_stream_id = Some(stream_id); self.local_qpack_encoder_opened = false; } };
        "Sets the local QPACK decoder unidirectional stream ID used to flush `SectionAck` / `StreamCancellation`." => pub fn set_local_qpack_decoder_stream(&mut self, stream_id: u64) { if self.local_qpack_decoder_stream_id != Some(stream_id) { self.local_qpack_decoder_stream_id = Some(stream_id); self.local_qpack_decoder_opened = false; } };
        "Returns a mutable reference to the underlying [`H3Connection`]." => pub fn connection_mut(&mut self) -> &mut H3Connection { &mut self.conn };
        "Releases buffered bytes and connection state for a reset bidirectional request stream." => pub fn reset_bidi_stream(&mut self, stream_id: u64) { self.bidi_streams.remove(&stream_id); self.conn.reset_request_stream(stream_id); };
    }

    fn send_all_uni<T: QuicTransport>(transport: &mut T, stream_id: u64, data: &[u8]) -> Result<usize, H3Error> {
        let mut sent = 0;
        while sent < data.len() {
            let n = transport.send_uni_stream(stream_id, &data[sent..]).map_err(|_| H3Error::ConnectionClosed)?;
            bail_if!(n == 0, H3Error::BufferTooSmall);
            sent = sent.saturating_add(n).min(data.len());
        }
        Ok(sent)
    }

    fn send_all_bidi<T: QuicTransport>(transport: &mut T, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, H3Error> {
        if data.is_empty() {
            let _ = transport.send_bidi_stream(stream_id, &[], fin).map_err(|_| H3Error::ConnectionClosed)?;
            return Ok(0);
        }
        let mut sent = 0;
        while sent < data.len() {
            let n = transport.send_bidi_stream(stream_id, &data[sent..], fin).map_err(|_| H3Error::ConnectionClosed)?;
            bail_if!(n == 0, H3Error::BufferTooSmall);
            sent = sent.saturating_add(n).min(data.len());
        }
        Ok(sent)
    }

    fn flush_decoder_out<T: QuicTransport>(&mut self, transport: &mut T) {
        let ack = self.conn.take_decoder_stream_bytes();
        let max_out = self.max_qpack_buf();
        if !ack.is_empty() {
            if self.local_qpack_decoder_stream_id.is_some() && !self.local_qpack_decoder_opened {
                let mut hdr = Vec::with_capacity(1);
                let _ = UniStreamType::QpackDecoder.encode(&mut hdr);
                if self.pending_decoder_out.append(&hdr, max_out).is_ok() {
                    self.local_qpack_decoder_opened = true;
                }
            }
            let _ = self.pending_decoder_out.append(&ack, max_out);
        }
        if let Some(id) = self.local_qpack_decoder_stream_id {
            while !self.pending_decoder_out.is_empty() {
                match transport.send_uni_stream(id, self.pending_decoder_out.as_slice()) {
                    Ok(0) | Err(_) => break,
                    Ok(written) => self.pending_decoder_out.consume(written),
                }
            }
        }
    }

    fn drain_buffered<F: FnMut(&[u8]) -> (usize, Option<H3Error>)>(buf: &mut CursorBuf, data: &[u8], max_buf: usize, mut drain: F) -> Result<(), H3Error> {
        if buf.is_empty() {
            let (pos, err) = drain(data);
            let rem = &data[pos..];
            if err.is_none() && !rem.is_empty() {
                buf.append(rem, max_buf)?;
            }
            return err.map_or(Ok(()), Err);
        }
        buf.append(data, max_buf)?;
        let (pos, err) = drain(buf.as_slice());
        if pos > 0 {
            buf.consume(pos);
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

    fn feed_qpack_stream(is_encoder: bool, conn: &mut H3Connection, buf: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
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
                    let mut unblocked_ids = Vec::new();
                    while let Some(res) = self.conn.poll_unblocked() {
                        let ev = res?;
                        let sid = match ev {
                            H3Event::RequestHeaders { stream_id, .. } | H3Event::InformationalResponse { stream_id, .. } | H3Event::Response { stream_id, .. } | H3Event::Trailers { stream_id } => Some(stream_id),
                            _ => None,
                        };
                        on_event(ev, &self.conn);
                        if let Some(id) = sid {
                            if self.bidi_streams.contains_key(&id) {
                                unblocked_ids.push(id);
                            }
                        }
                    }
                    for sid in unblocked_ids {
                        if let Some(st) = self.bidi_streams.remove(&sid) {
                            let pfin = st.pending_fin;
                            self.drain_bidi_state(sid, st, &[], pfin, on_event)?;
                        }
                    }
                }
                UniStreamType::QpackDecoder => {
                    Self::feed_qpack_stream(false, &mut self.conn, &mut self.qpack_dec_buf, rem, MAX_QPACK_DECODER_BUF)?;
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

    fn drain_bidi_slice<F: FnMut(H3Event<'_>, &H3Connection)>(conn: &mut H3Connection, stream_id: u64, slice: &[u8], fin: bool, remaining_data: &mut u64, on_event: &mut F) -> Result<(usize, bool), H3Error> {
        let max_payload = conn.config().max_frame_payload_size as u64;
        let mut pos = 0usize;
        while pos < slice.len() {
            if *remaining_data > 0 {
                let avail = (slice.len() - pos) as u64;
                let take = avail.min(*remaining_data) as usize;
                *remaining_data -= take as u64;
                let is_last = fin && (pos + take == slice.len()) && *remaining_data == 0;
                let ev = conn.feed_request_data_chunk(stream_id, &slice[pos..pos + take], is_last)?;
                on_event(ev, conn);
                pos += take;
                continue;
            }
            let (hdr, hdr_len) = match H3FrameHeader::decode(&slice[pos..]) {
                Ok(v) => v,
                Err(H3Error::Incomplete) => return Ok((pos, false)),
                Err(e) => return Err(e),
            };
            if hdr.frame_type == H3FrameType::Data {
                bail_if!(hdr.length > max_payload, H3Error::FrameTooLarge);
                pos += hdr_len;
                if hdr.length == 0 {
                    let is_last = fin && pos == slice.len();
                    let ev = conn.feed_request_data_chunk(stream_id, &[], is_last)?;
                    on_event(ev, conn);
                } else {
                    *remaining_data = hdr.length;
                }
                continue;
            }
            match conn.feed_request_frame(stream_id, &slice[pos..], fin) {
                Ok((ev, n)) => {
                    let blocked = matches!(ev, H3Event::HeadersBlocked { .. });
                    on_event(ev, conn);
                    pos += n;
                    if blocked {
                        return Ok((pos, true));
                    }
                }
                Err(H3Error::Incomplete) => return Ok((pos, false)),
                Err(e) => return Err(e),
            }
        }
        Ok((pos, false))
    }

    fn drain_bidi_state<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, mut st: BidiStreamState, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        let max_buf = self.max_frame_buf();
        if self.conn.is_stream_blocked(stream_id) {
            if !data.is_empty() {
                if let Err(e) = st.buf.append(data, max_buf) {
                    self.conn.reset_request_stream(stream_id);
                    return Err(e);
                }
            }
            st.pending_fin |= fin;
            self.bidi_streams.insert(stream_id, st);
            return Ok(());
        }
        let use_buf = !st.buf.is_empty();
        if use_buf {
            if let Err(e) = st.buf.append(data, max_buf) {
                self.conn.reset_request_stream(stream_id);
                return Err(e);
            }
        }
        let had_data = !data.is_empty() || use_buf;
        let slice = if use_buf { st.buf.as_slice() } else { data };
        let (pos, blocked) = match Self::drain_bidi_slice(&mut self.conn, stream_id, slice, fin, &mut st.remaining_data, on_event) {
            Ok(v) => v,
            Err(e) => {
                self.conn.reset_request_stream(stream_id);
                return Err(e);
            }
        };
        if use_buf {
            st.buf.consume(pos);
        } else if pos < data.len() {
            if let Err(e) = st.buf.append(&data[pos..], max_buf) {
                self.conn.reset_request_stream(stream_id);
                return Err(e);
            }
        }
        if blocked {
            st.pending_fin = fin;
            self.bidi_streams.insert(stream_id, st);
            return Ok(());
        }
        if !st.buf.is_empty() || st.remaining_data > 0 {
            if fin {
                self.conn.reset_request_stream(stream_id);
                return Err(H3Error::FrameError);
            }
            self.bidi_streams.insert(stream_id, st);
        } else if fin && !had_data {
            self.conn.finish_request_stream(stream_id)?;
        }
        Ok(())
    }

    fn handle_bidi_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        let st = match self.bidi_streams.remove(&stream_id) {
            Some(st) => st,
            None => {
                if !self.conn.has_active_stream(stream_id) {
                    bail_if!(self.conn.active_stream_count() + self.unstarted_bidi_count() >= self.conn.config().max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded);
                }
                BidiStreamState::default()
            }
        };
        self.drain_bidi_state(stream_id, st, data, fin, on_event)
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
                self.bidi_streams.remove(&stream_id);
                let ev = self.conn.on_stream_reset(stream_id, error_code);
                on_event(ev, &self.conn);
                self.flush_decoder_out(transport);
            }
            TransportEvent::Datagram { data } => {
                let ev = self.conn.feed_datagram(data)?;
                on_event(ev, &self.conn);
            }
            TransportEvent::HandshakeAlpn { alpn } => self.conn.lifecycle_mut().on_handshake_alpn(alpn)?,
            TransportEvent::HandshakeConfirmed => self.conn.lifecycle_mut().confirm_handshake()?,
            TransportEvent::AddressValidated => self.conn.lifecycle_mut().validate_address(),
            TransportEvent::ZeroRttPacket { header } => self.conn.lifecycle_mut().on_zero_rtt_packet(&header)?,
            TransportEvent::ConnectionClose { frame } => self.conn.lifecycle_mut().on_connection_close(&frame),
            TransportEvent::StatelessReset => self.conn.lifecycle_mut().on_stateless_reset(),
        }
        Ok(())
    }

    /// Opens the local HTTP/3 Control unidirectional stream (`stream_id`) and sends the initial `SETTINGS` frame.
    pub fn open_local_control_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64) -> Result<usize, H3Error> {
        self.tx_wire_buf.clear();
        self.conn.encode_local_control_stream(&mut self.tx_wire_buf)?;
        self.local_control_stream_id = Some(stream_id);
        Self::send_all_uni(transport, stream_id, &self.tx_wire_buf)
    }

    /// Sends a graceful `GOAWAY` frame on the local Control stream, enforcing monotonic IDs.
    pub fn send_goaway<T: QuicTransport>(&mut self, transport: &mut T, id: u64) -> Result<usize, H3Error> {
        let ctrl_id = self.local_control_stream_id.ok_or(H3Error::IdError)?;
        self.tx_wire_buf.clear();
        self.conn.encode_goaway(id, &mut self.tx_wire_buf)?;
        Self::send_all_uni(transport, ctrl_id, &self.tx_wire_buf)
    }

    /// Sends an RFC 9218 `PRIORITY_UPDATE` frame on the local Control stream.
    pub fn send_priority_update<T: QuicTransport>(&mut self, transport: &mut T, is_push: bool, element_id: u64, priority_field_value: &[u8]) -> Result<usize, H3Error> {
        let ctrl_id = self.local_control_stream_id.ok_or(H3Error::IdError)?;
        self.tx_wire_buf.clear();
        self.conn.encode_priority_update(is_push, element_id, priority_field_value, &mut self.tx_wire_buf)?;
        Self::send_all_uni(transport, ctrl_id, &self.tx_wire_buf)
    }

    /// Encodes and sends an RFC 9297 HTTP/3 Datagram associated with client-initiated bidirectional `stream_id`.
    pub fn send_datagram<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, payload: &[u8]) -> Result<usize, H3Error> {
        bail_if!(self.conn.lifecycle().is_closed(), H3Error::ConnectionClosed);
        bail_if!(!self.conn.h3_datagram_enabled(), H3Error::SettingsError);
        self.tx_wire_buf.clear();
        encode_h3_datagram(stream_id, payload, &mut self.tx_wire_buf)?;
        transport.send_datagram(&self.tx_wire_buf).map_err(|_| H3Error::ConnectionClosed)
    }

    fn prepare_qpack_encoder_stream(&mut self) -> Option<u64> {
        let enc_id = self.local_qpack_encoder_stream_id?;
        self.tx_enc_buf.clear();
        if !self.local_qpack_encoder_opened {
            let _ = UniStreamType::QpackEncoder.encode(&mut self.tx_enc_buf);
        }
        let peer_cap = usize::try_from(self.conn.peer_settings().qpack_max_table_capacity).unwrap_or(usize::MAX);
        let cap = peer_cap.min(self.conn.config().qpack_max_table_capacity);
        if cap > 0 && self.conn.encoder().dynamic_table().max_capacity() == 0 {
            self.conn.encoder_mut().set_max_table_capacity(cap, Some(&mut self.tx_enc_buf));
        }
        Some(enc_id)
    }

    fn flush_qpack_encoder_stream<T: QuicTransport>(&mut self, transport: &mut T, enc_id: Option<u64>) -> Result<(), H3Error> {
        let Some(id) = enc_id else { return Ok(()) };
        let header_only = !self.local_qpack_encoder_opened && self.tx_enc_buf.len() <= 1;
        if self.tx_enc_buf.is_empty() || header_only {
            return Ok(());
        }
        Self::send_all_uni(transport, id, &self.tx_enc_buf)?;
        self.local_qpack_encoder_opened = true;
        Ok(())
    }

    fn send_encoded_bidi<T: QuicTransport>(&mut self, transport: &mut T, enc_id: Option<u64>, stream_id: u64, body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        if let Some(payload) = body.filter(|p| !p.is_empty()) {
            self.conn.encode_data(payload, &mut self.tx_wire_buf)?;
        }
        self.flush_qpack_encoder_stream(transport, enc_id)?;
        Self::send_all_bidi(transport, stream_id, &self.tx_wire_buf, fin)
    }

    /// Encodes and sends a `HEADERS` frame on bidirectional `stream_id`.
    pub fn send_headers<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, H3Error> {
        let enc_id = self.prepare_qpack_encoder_stream();
        self.tx_wire_buf.clear();
        let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
        self.conn.encode_headers(stream_id, headers, &mut self.tx_wire_buf, enc_out)?;
        self.send_encoded_bidi(transport, enc_id, stream_id, None, fin)
    }

    /// Encodes and sends a `HEADERS` frame on bidirectional `stream_id` with per-header [`IndexingMode`] controls.
    pub fn send_headers_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], fin: bool) -> Result<usize, H3Error> {
        let enc_id = self.prepare_qpack_encoder_stream();
        self.tx_wire_buf.clear();
        let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
        self.conn.encode_headers_with_modes(stream_id, headers, &mut self.tx_wire_buf, enc_out)?;
        self.send_encoded_bidi(transport, enc_id, stream_id, None, fin)
    }

    /// Encodes an HTTP/3 request (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id`,
    /// enforcing peer `GOAWAY` and RFC 9220 `SETTINGS_ENABLE_CONNECT_PROTOCOL` for `:protocol`.
    pub fn send_request<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        if self.conn.role() != H3Role::Client {
            bail_if!(self.conn.peer_goaway_id().is_some_and(|gid| stream_id >= gid), H3Error::IdError);
            bail_if!(!self.conn.peer_enable_connect_protocol() && headers.iter().any(|&(k, _)| k == b":protocol"), H3Error::InvalidPseudoHeader);
        }
        let enc_id = self.prepare_qpack_encoder_stream();
        self.tx_wire_buf.clear();
        let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
        self.conn.encode_headers(stream_id, headers, &mut self.tx_wire_buf, enc_out)?;
        self.send_encoded_bidi(transport, enc_id, stream_id, body, fin)
    }

    /// Encodes an HTTP/3 request with per-header [`IndexingMode`] controls and sends it on `stream_id`.
    pub fn send_request_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        if self.conn.role() != H3Role::Client {
            bail_if!(self.conn.peer_goaway_id().is_some_and(|gid| stream_id >= gid), H3Error::IdError);
            bail_if!(!self.conn.peer_enable_connect_protocol() && headers.iter().any(|&(k, _, _)| k == b":protocol"), H3Error::InvalidPseudoHeader);
        }
        let enc_id = self.prepare_qpack_encoder_stream();
        self.tx_wire_buf.clear();
        let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
        self.conn.encode_headers_with_modes(stream_id, headers, &mut self.tx_wire_buf, enc_out)?;
        self.send_encoded_bidi(transport, enc_id, stream_id, body, fin)
    }

    /// Encodes an HTTP/3 response (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id`.
    pub fn send_response<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        let enc_id = self.prepare_qpack_encoder_stream();
        self.tx_wire_buf.clear();
        let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
        self.conn.encode_trailers(stream_id, headers, &mut self.tx_wire_buf, enc_out)?;
        self.send_encoded_bidi(transport, enc_id, stream_id, body, fin)
    }

    /// Encodes an HTTP/3 response with per-header [`IndexingMode`] controls and sends it on `stream_id`.
    pub fn send_response_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        let enc_id = self.prepare_qpack_encoder_stream();
        self.tx_wire_buf.clear();
        let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
        self.conn.encode_trailers_with_modes(stream_id, headers, &mut self.tx_wire_buf, enc_out)?;
        self.send_encoded_bidi(transport, enc_id, stream_id, body, fin)
    }

    /// Sends a streaming `DATA` frame chunk on `stream_id` (or empty `FIN` if `payload` is empty and `fin == true`).
    pub fn send_data<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
        bail_if!(self.conn.lifecycle().is_closed(), H3Error::ConnectionClosed);
        bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
        if payload.is_empty() {
            return Self::send_all_bidi(transport, stream_id, &[], fin);
        }
        self.tx_wire_buf.clear();
        self.conn.encode_data(payload, &mut self.tx_wire_buf)?;
        Self::send_all_bidi(transport, stream_id, &self.tx_wire_buf, fin)
    }

    /// Sends a trailing `HEADERS` frame on `stream_id` with `FIN = true`.
    pub fn send_trailers<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, trailers: &[(&[u8], &[u8])]) -> Result<usize, H3Error> {
        let enc_id = self.prepare_qpack_encoder_stream();
        self.tx_wire_buf.clear();
        let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
        self.conn.encode_trailers(stream_id, trailers, &mut self.tx_wire_buf, enc_out)?;
        self.send_encoded_bidi(transport, enc_id, stream_id, None, true)
    }

    /// Sends a trailing `HEADERS` frame on `stream_id` with per-header [`IndexingMode`] controls and `FIN = true`.
    pub fn send_trailers_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, trailers: &[(&[u8], &[u8], IndexingMode)]) -> Result<usize, H3Error> {
        let enc_id = self.prepare_qpack_encoder_stream();
        self.tx_wire_buf.clear();
        let enc_out = enc_id.map(|_| &mut self.tx_enc_buf);
        self.conn.encode_trailers_with_modes(stream_id, trailers, &mut self.tx_wire_buf, enc_out)?;
        self.send_encoded_bidi(transport, enc_id, stream_id, None, true)
    }

    /// Resets `stream_id` locally and notifies `transport` with `error_code`, flushing any QPACK cancellation.
    pub fn reset_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, error_code: H3ErrorCode) -> Result<(), H3Error> {
        self.reset_bidi_stream(stream_id);
        self.flush_decoder_out(transport);
        transport.reset_stream(stream_id, error_code).map_err(|_| H3Error::ConnectionClosed)
    }
}
