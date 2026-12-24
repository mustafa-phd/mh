//! QUIC transport integration layer (`QuicTransport`, `H3TransportDriver`, and optional `TokioQuicheTransport`)
//! with invariant-preserving inbound/outbound buffer accounting, RFC 9218 O(1) priority scheduling,
//! write-after-FIN enforcement, and empty-FIN flow-control backpressure retention.

use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{IntMap, IntSet};

use crate::conn::{H3Connection, H3Event, H3Role};
use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{encode_h3_datagram, H3FrameHeader, H3FrameType, UniStreamType};
use crate::qpack::IndexingMode;
use crate::quic::{ConnectionCloseFrame, QuicPacketHeader};

const FRAME_HEADER_OVERHEAD: usize = 16;
const MAX_QPACK_DECODER_BUF: usize = 1024;

compact_items! {
    #[derive(Clone, Debug, Default)] struct CursorBuf { buf: Vec<u8>, pos: usize }
    impl CursorBuf {
        #[inline] fn as_slice(&self) -> &[u8] { &self.buf[self.pos..] }
        #[inline] fn len(&self) -> usize { self.buf.len() - self.pos }
        #[inline] fn is_empty(&self) -> bool { self.pos == self.buf.len() }
        #[inline] fn clear(&mut self) { self.buf.clear(); self.pos = 0; }
        #[inline] fn compact(&mut self) { if self.pos > 0 { let rem = self.len(); self.buf.copy_within(self.pos.., 0); self.buf.truncate(rem); self.pos = 0; } }
        #[inline] fn consume(&mut self, n: usize) { self.pos = self.pos.saturating_add(n).min(self.buf.len()); if self.pos == self.buf.len() { self.clear(); } else if self.pos >= 4096 && self.pos * 2 >= self.buf.len() { self.compact(); } }
        #[inline] fn append(&mut self, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
            bail_if!(self.len().saturating_add(data.len()) > max_buf, H3Error::FrameTooLarge);
            if self.pos > 0 && self.buf.len().saturating_add(data.len()) > max_buf { self.compact(); }
            self.buf.extend_from_slice(data);
            Ok(())
        }
    }

    #[derive(Clone, Debug, Default)] struct BidiStreamState { buf: CursorBuf, remaining_data: u64, pending_fin: bool, counted_unstarted: bool }
    #[derive(Clone, Debug, Default)] struct PendingBidiOut { buf: CursorBuf, fin: bool, in_prio_queue: bool, queued_urgency: u8, prev: Option<u64>, next: Option<u64> }

    /// Inbound bidirectional stream reassembly table with structural `unstarted` and `total_bytes` accounting.
    #[derive(Clone, Debug, Default)] struct BidiInTable { streams: IntMap<BidiStreamState>, unstarted: usize, total_bytes: usize }
    impl BidiInTable {
        #[inline] const fn unstarted_count(&self) -> usize { self.unstarted }
        #[inline] const fn total_bytes(&self) -> usize { self.total_bytes }
        #[inline] fn contains(&self, stream_id: u64) -> bool { self.streams.contains_key(stream_id) }
        #[inline] fn insert(&mut self, stream_id: u64, mut st: BidiStreamState, is_active: bool) {
            st.counted_unstarted = !is_active;
            if !is_active { self.unstarted += 1; }
            self.total_bytes = self.total_bytes.saturating_add(st.buf.len());
            if let Some(prev) = self.streams.insert(stream_id, st) {
                if prev.counted_unstarted { self.unstarted = self.unstarted.saturating_sub(1); }
                self.total_bytes = self.total_bytes.saturating_sub(prev.buf.len());
            }
        }
        #[inline] fn remove(&mut self, stream_id: u64) -> Option<BidiStreamState> {
            let prev = self.streams.remove(stream_id)?;
            if prev.counted_unstarted { self.unstarted = self.unstarted.saturating_sub(1); }
            self.total_bytes = self.total_bytes.saturating_sub(prev.buf.len());
            Some(prev)
        }
    }

    /// Outbound bidirectional stream queue with O(1) RFC 9218 8-bucket priority scheduling,
    /// structural `total_bytes` accounting, write-after-FIN prohibition, and empty-FIN retention.
    #[derive(Clone, Debug, Default)] struct BidiOutQueue {
        entries: IntMap<PendingBidiOut>,
        prio_heads: [Option<(u64, u64)>; 8],
        prio_mask: u8,
        stalled_buf: Vec<(u8, u64)>,
        total_bytes: usize,
    }
    impl BidiOutQueue {
        #[inline] fn is_empty(&self) -> bool { self.entries.is_empty() }
        #[inline] fn len(&self) -> usize { self.entries.len() }
        #[inline] const fn total_bytes(&self) -> usize { self.total_bytes }
        #[inline] fn has_queued_fin(&self, stream_id: u64) -> bool { self.entries.get(stream_id).is_some_and(|e| e.fin) }
        #[inline] fn unlink_prio(&mut self, u: usize, prev: Option<u64>, next: Option<u64>) {
            if let Some(p) = prev { if let Some(pe) = self.entries.get_mut(p) { pe.next = next; } }
            if let Some(n) = next { if let Some(ne) = self.entries.get_mut(n) { ne.prev = prev; } }
            match (prev, next) {
                (None, None) => { self.prio_heads[u] = None; self.prio_mask &= !(1u8 << u); }
                (None, Some(n)) => if let Some(h) = self.prio_heads[u].as_mut() { h.0 = n; },
                (Some(p), None) => if let Some(h) = self.prio_heads[u].as_mut() { h.1 = p; },
                _ => {}
            }
        }
        #[inline] fn insert_entry(&mut self, stream_id: u64, entry: PendingBidiOut) {
            self.total_bytes = self.total_bytes.saturating_add(entry.buf.len());
            if let Some(prev) = self.entries.insert(stream_id, entry) { self.total_bytes = self.total_bytes.saturating_sub(prev.buf.len()); }
        }
        #[inline] fn take_entry(&mut self, stream_id: u64) -> Option<PendingBidiOut> {
            let e = self.entries.remove(stream_id)?;
            self.total_bytes = self.total_bytes.saturating_sub(e.buf.len());
            Some(e)
        }
        #[inline] fn remove(&mut self, stream_id: u64) {
            if let Some(e) = self.take_entry(stream_id) {
                if e.in_prio_queue { self.unlink_prio(e.queued_urgency as usize, e.prev, e.next); }
            }
        }
        #[inline] fn push_prio(&mut self, u: usize, stream_id: u64) {
            let old_tail = self.prio_heads[u].map(|(_, t)| t);
            let Some(e) = self.entries.get_mut(stream_id) else { return };
            if e.in_prio_queue { return; }
            (e.in_prio_queue, e.queued_urgency, e.prev, e.next) = (true, u as u8, old_tail, None);
            if let Some(t) = old_tail { if let Some(te) = self.entries.get_mut(t) { te.next = Some(stream_id); } self.prio_heads[u].as_mut().unwrap().1 = stream_id; } else { self.prio_heads[u] = Some((stream_id, stream_id)); }
            self.prio_mask |= 1u8 << u;
        }
        #[inline] fn insert_and_enqueue(&mut self, stream_id: u64, entry: PendingBidiOut, urgency: u8) {
            self.insert_entry(stream_id, entry);
            self.push_prio(urgency.min(7) as usize, stream_id);
        }
        #[inline] fn take_unlinked(&mut self, stream_id: u64) -> Option<PendingBidiOut> {
            let mut e = self.take_entry(stream_id)?;
            if e.in_prio_queue { self.unlink_prio(e.queued_urgency as usize, e.prev, e.next); (e.in_prio_queue, e.prev, e.next) = (false, None, None); }
            Some(e)
        }
        #[inline] fn pop_prio(&mut self, u: usize) -> Option<(u64, PendingBidiOut)> {
            let (sid, _) = self.prio_heads[u]?; let mut e = self.take_entry(sid)?;
            self.unlink_prio(u, e.prev, e.next); (e.in_prio_queue, e.prev, e.next) = (false, None, None); Some((sid, e))
        }
        #[inline] fn requeue_stalled(&mut self) {
            let mut s = core::mem::take(&mut self.stalled_buf);
            for &(u, id) in &s { self.push_prio(u as usize, id); }
            s.clear(); self.stalled_buf = s;
        }
        fn flush_step<T: QuicTransport>(transport: &mut T, stream_id: u64, buf: &mut CursorBuf, pending_fin: &mut bool) -> Result<(usize, bool), H3Error> {
            let slice = buf.as_slice();
            if slice.is_empty() {
                if !*pending_fin { return Ok((0, false)); }
                return match transport.send_bidi_fin(stream_id) {
                    Ok(true) => { *pending_fin = false; Ok((0, true)) }
                    Ok(false) => Ok((0, false)),
                    Err(_) => Err(H3Error::ConnectionClosed),
                };
            }
            match transport.send_bidi_stream(stream_id, slice, *pending_fin) {
                Ok(0) => Ok((0, false)),
                Ok(n) => { let adv = n.min(slice.len()); if *pending_fin && adv == slice.len() { *pending_fin = false; } buf.consume(adv); Ok((adv, true)) }
                Err(_) => Err(H3Error::ConnectionClosed),
            }
        }
        fn flush_entry<T: QuicTransport>(transport: &mut T, stream_id: u64, buf: &mut CursorBuf, pending_fin: &mut bool) -> Result<usize, H3Error> {
            let mut total = 0usize;
            while !buf.is_empty() || *pending_fin { let (adv, progressed) = Self::flush_step(transport, stream_id, buf, pending_fin)?; total += adv; if !progressed { break; } }
            Ok(total)
        }
        fn flush_all<T: QuicTransport>(&mut self, transport: &mut T, conn: &mut H3Connection) -> Result<usize, H3Error> {
            if self.entries.is_empty() { return Ok(0); }
            let mut total = 0usize;
            self.stalled_buf.clear();
            while self.prio_mask != 0 {
                let u = self.prio_mask.trailing_zeros() as usize;
                let Some((sid, mut entry)) = self.pop_prio(u) else { self.prio_mask &= !(1u8 << u); continue; };
                let prio = conn.stream_priority(sid); let actual_u = prio.urgency.min(7) as usize;
                if actual_u != u { self.insert_and_enqueue(sid, entry, actual_u as u8); continue; }
                let had_fin = entry.fin;
                let step = if prio.incremental { Self::flush_step(transport, sid, &mut entry.buf, &mut entry.fin) } else { Self::flush_entry(transport, sid, &mut entry.buf, &mut entry.fin).map(|n| (n, false)) };
                let remaining = !entry.buf.is_empty() || entry.fin;
                match step {
                    Ok((n, progressed)) => { total += n; if remaining { self.insert_entry(sid, entry); if progressed { self.push_prio(u, sid); } else { self.stalled_buf.push((u as u8, sid)); } } else if had_fin { conn.clear_stream_priority(sid); } }
                    Err(e) => { if remaining { self.insert_entry(sid, entry); self.stalled_buf.push((u as u8, sid)); } self.requeue_stalled(); return Err(e); }
                }
            }
            self.requeue_stalled();
            Ok(total)
        }
    }
}

doc_enum! {
    /// Stream- and connection-level transport event delivered from a QUIC implementation into [`H3TransportDriver`].
    #[non_exhaustive]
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

macro_rules! define_send_hdr_methods {
    ($($doc:literal => $fn_name:ident($(@role $role:ident,)? $($arg:ident: $ty:ty),+) => ($body_expr:expr, $fin_expr:expr, $enc_m:ident, $hdr_arg:ident);)*) => {
        $(#[doc = $doc] pub fn $fn_name<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, $($arg: $ty),+) -> Result<usize, H3Error> {
            $(bail_if!(self.conn.role() != H3Role::$role, H3Error::FrameUnexpected);)?
            self.send_headers_inner(transport, stream_id, $body_expr, $fin_expr, |c, w, e| c.$enc_m(stream_id, $hdr_arg, w, e))
        })*
    };
}

compact_items! {
    /// Zero-dependency abstraction over a QUIC transport (e.g. `tokio-quiche`, `quiche`, or in-memory mock).
    pub trait QuicTransport {
        /// Transport-specific I/O error type.
        type Error;
        /// Writes `data` to a local unidirectional QUIC stream (e.g. Control or QPACK Decoder stream).
        fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error>;
        /// Writes `data` to a bidirectional QUIC stream, optionally setting `FIN`.
        fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error>;
        /// Sends an empty `FIN` on bidirectional `stream_id`, returning `Ok(true)` if accepted or `Ok(false)` if blocked by QUIC flow control.
        fn send_bidi_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> { self.send_bidi_stream(stream_id, &[], true).map(|_| true) }
        /// Closes the QUIC connection with an HTTP/3 application error code and reason phrase.
        fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error>;
        /// Resets a bidirectional QUIC stream with an HTTP/3 application error code (optional, no-op by default).
        fn reset_stream(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> { Ok(()) }
        /// Sends a QUIC `STOP_SENDING` frame for a peer-initiated stream (optional, no-op by default).
        fn stop_sending(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> { Ok(()) }
        /// Sends an RFC 9221 / RFC 9297 QUIC `DATAGRAM` frame payload (optional, no-op by default).
        fn send_datagram(&mut self, _data: &[u8]) -> Result<usize, Self::Error> { Ok(0) }
        /// Returns the maximum writable QUIC `DATAGRAM` payload size in bytes, if supported by the transport.
        fn max_datagram_size(&self) -> Option<usize> { None }
    }

    /// High-level driver that routes [`TransportEvent`]s from any [`QuicTransport`] into an [`H3Connection`]
    /// with bounded unidirectional tracking, backpressure-safe outbound queues, RFC 9218 priority scheduling,
    /// incremental `DATA` streaming, fragmented reassembly, and zero-copy buffer reuse.
    #[derive(Clone, Debug)]
    pub struct H3TransportDriver {
        conn: H3Connection, unknown_uni_streams: IntSet, pending_uni_types: IntMap<([u8; 8], u8)>,
        control_buf: CursorBuf, qpack_enc_buf: CursorBuf, qpack_dec_buf: CursorBuf,
        bidi_in: BidiInTable, bidi_out: BidiOutQueue,
        pending_control_out: CursorBuf, pending_encoder_out: CursorBuf, pending_decoder_out: CursorBuf,
        unblocked_buf: Vec<u64>, tx_wire_buf: Vec<u8>, tx_enc_buf: Vec<u8>,
        local_control_stream_id: Option<u64>, local_qpack_encoder_stream_id: Option<u64>, local_qpack_encoder_opened: bool,
        local_qpack_decoder_stream_id: Option<u64>, local_qpack_decoder_opened: bool,
    }

    impl H3TransportDriver {
        /// Wraps an [`H3Connection`] in a transport driver.
        pub fn new(conn: H3Connection) -> Self {
            Self {
                conn, unknown_uni_streams: IntSet::new(), pending_uni_types: IntMap::new(),
                control_buf: CursorBuf::default(), qpack_enc_buf: CursorBuf::default(), qpack_dec_buf: CursorBuf::default(),
                bidi_in: BidiInTable::default(), bidi_out: BidiOutQueue::default(),
                pending_control_out: CursorBuf::default(), pending_encoder_out: CursorBuf::default(), pending_decoder_out: CursorBuf::default(),
                unblocked_buf: Vec::new(), tx_wire_buf: Vec::new(), tx_enc_buf: Vec::new(),
                local_control_stream_id: None, local_qpack_encoder_stream_id: None, local_qpack_encoder_opened: false,
                local_qpack_decoder_stream_id: None, local_qpack_decoder_opened: false,
            }
        }
        pub_getters! {
            "Returns a shared reference to the underlying [`H3Connection`]." => pub const fn connection(&self) -> &H3Connection { &self.conn };
            "Returns the configured local Control stream ID, if set." => pub const fn local_control_stream_id(&self) -> Option<u64> { self.local_control_stream_id };
            "Returns the configured local QPACK encoder stream ID, if set." => pub const fn local_qpack_encoder_stream_id(&self) -> Option<u64> { self.local_qpack_encoder_stream_id };
            "Returns the configured local QPACK decoder stream ID, if set." => pub const fn local_qpack_decoder_stream_id(&self) -> Option<u64> { self.local_qpack_decoder_stream_id };
            "Returns the aggregate bytes currently buffered across all inbound and outbound bidirectional streams." => pub const fn buffered_stream_bytes(&self) -> usize { self.bidi_in.total_bytes().saturating_add(self.bidi_out.total_bytes()) };
        }
        pub_getters! {
            "Returns the number of currently tracked non-critical/pending unidirectional streams." => pub fn tracked_uni_stream_count(&self) -> usize { self.unknown_uni_streams.len() + self.pending_uni_types.len() };
            "Returns `true` if any outbound control, QPACK, or bidirectional stream bytes are queued awaiting QUIC flow control." => pub fn has_pending_writes(&self) -> bool { !self.pending_control_out.is_empty() || !self.pending_encoder_out.is_empty() || !self.pending_decoder_out.is_empty() || !self.bidi_out.is_empty() };
            "Internal frame buffer limit." => fn max_frame_buf(&self) -> usize { self.conn.config().max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD) };
            "Internal aggregate bidirectional stream buffer limit." => fn max_total_stream_buf(&self) -> usize { self.conn.config().max_total_buffered_bytes };
            "Internal QPACK encoder buffer limit." => fn max_qpack_buf(&self) -> usize { self.conn.config().qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD) };
            "Internal known uni stream lookup." => fn known_uni_type(&self, stream_id: u64) -> Option<UniStreamType> {
                let sid = Some(stream_id);
                if self.conn.control_stream_id() == sid { Some(UniStreamType::Control) }
                else if self.conn.qpack_encoder_stream_id() == sid { Some(UniStreamType::QpackEncoder) }
                else if self.conn.qpack_decoder_stream_id() == sid { Some(UniStreamType::QpackDecoder) }
                else if self.unknown_uni_streams.contains(stream_id) { Some(UniStreamType::Unknown(0)) }
                else { None }
            };
        }
        pub_getters! {
            "Sets the local Control unidirectional stream ID used to send `SETTINGS`, `GOAWAY`, and `PRIORITY_UPDATE`." => pub fn set_local_control_stream(&mut self, stream_id: u64) { self.local_control_stream_id = Some(stream_id); };
            "Sets the local QPACK encoder unidirectional stream ID used to flush dynamic table instructions." => pub fn set_local_qpack_encoder_stream(&mut self, stream_id: u64) { if self.local_qpack_encoder_stream_id != Some(stream_id) { self.local_qpack_encoder_stream_id = Some(stream_id); self.local_qpack_encoder_opened = false; self.pending_encoder_out.clear(); } };
            "Sets the local QPACK decoder unidirectional stream ID used to flush `SectionAck` / `StreamCancellation`." => pub fn set_local_qpack_decoder_stream(&mut self, stream_id: u64) { if self.local_qpack_decoder_stream_id != Some(stream_id) { self.local_qpack_decoder_stream_id = Some(stream_id); self.local_qpack_decoder_opened = false; self.pending_decoder_out.clear(); } };
            "Returns a mutable reference to the underlying [`H3Connection`]." => pub fn connection_mut(&mut self) -> &mut H3Connection { &mut self.conn };
            "Releases buffered bytes and connection state for a reset bidirectional request stream." => pub fn reset_bidi_stream(&mut self, stream_id: u64) { self.bidi_in.remove(stream_id); self.bidi_out.remove(stream_id); self.conn.reset_request_stream(stream_id); };
        }

        #[inline] fn release_uni_stream(&mut self, stream_id: u64) { self.unknown_uni_streams.remove(stream_id); self.pending_uni_types.remove(stream_id); }
        #[inline] fn check_stream_buf_cap(&self, cur_len: usize, add_len: usize) -> Result<(), H3Error> {
            bail_if!(self.buffered_stream_bytes().saturating_add(cur_len).saturating_add(add_len) > self.max_total_stream_buf(), H3Error::FrameTooLarge);
            Ok(())
        }
        fn flush_uni_queue<T: QuicTransport>(transport: &mut T, stream_id: u64, queue: &mut CursorBuf) -> Result<usize, H3Error> {
            let mut total = 0usize;
            while !queue.is_empty() { match transport.send_uni_stream(stream_id, queue.as_slice()) { Ok(0) => break, Ok(n) => { let adv = n.min(queue.len()); queue.consume(adv); total += adv; } Err(_) => return Err(H3Error::ConnectionClosed) } }
            Ok(total)
        }
        fn send_or_queue_uni<T: QuicTransport>(transport: &mut T, stream_id: u64, queue: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<usize, H3Error> {
            let mut total = Self::flush_uni_queue(transport, stream_id, queue)?;
            if !queue.is_empty() { queue.append(data, max_buf)?; return Ok(total); }
            let mut sent = 0usize;
            while sent < data.len() { match transport.send_uni_stream(stream_id, &data[sent..]) { Ok(0) => { queue.append(&data[sent..], max_buf)?; break; } Ok(n) => { let adv = n.min(data.len() - sent); sent += adv; total += adv; } Err(_) => return Err(H3Error::ConnectionClosed) } }
            Ok(total)
        }
        fn send_or_queue_bidi_parts<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, head: &[u8], tail: &[u8], fin: bool, error_on_zero_fresh: bool) -> Result<usize, H3Error> {
            let max_buf = self.max_frame_buf();
            let urgency = self.conn.stream_priority(stream_id).urgency;
            let total_len = head.len().saturating_add(tail.len());
            if let Some(mut entry) = self.bidi_out.take_unlinked(stream_id) {
                if entry.fin { self.bidi_out.insert_and_enqueue(stream_id, entry, urgency); return Err(H3Error::FrameUnexpected); }
                let total = match BidiOutQueue::flush_entry(transport, stream_id, &mut entry.buf, &mut entry.fin) { Ok(n) => n, Err(e) => { self.bidi_out.insert_and_enqueue(stream_id, entry, urgency); return Err(e); } };
                if !entry.buf.is_empty() || entry.fin {
                    if let Err(e) = self.check_stream_buf_cap(entry.buf.len(), total_len).and_then(|()| {
                        bail_if!(entry.buf.len().saturating_add(total_len) > max_buf, H3Error::FrameTooLarge);
                        if !head.is_empty() { entry.buf.append(head, max_buf)?; }
                        if !tail.is_empty() { entry.buf.append(tail, max_buf)?; }
                        Ok(())
                    }) {
                        self.bidi_out.insert_and_enqueue(stream_id, entry, urgency); return Err(e);
                    }
                    entry.fin |= fin;
                    let flush_res = BidiOutQueue::flush_entry(transport, stream_id, &mut entry.buf, &mut entry.fin);
                    if !entry.buf.is_empty() || entry.fin { self.bidi_out.insert_and_enqueue(stream_id, entry, urgency); } else if fin { self.conn.clear_stream_priority(stream_id); }
                    return Ok(total + flush_res?);
                }
            }
            if total_len == 0 {
                if !fin { return Ok(0); }
                return match transport.send_bidi_fin(stream_id) {
                    Ok(true) => { self.conn.clear_stream_priority(stream_id); Ok(0) }
                    Ok(false) => {
                        bail_if!(self.bidi_out.len() >= self.conn.metadata_cap(), H3Error::MaxConcurrentStreamsExceeded);
                        self.bidi_out.insert_and_enqueue(stream_id, PendingBidiOut { buf: CursorBuf::default(), fin: true, in_prio_queue: false, queued_urgency: 0, prev: None, next: None }, urgency);
                        Ok(0)
                    }
                    Err(_) => Err(H3Error::ConnectionClosed),
                };
            }
            bail_if!(self.bidi_out.len() >= self.conn.metadata_cap(), H3Error::MaxConcurrentStreamsExceeded);
            bail_if!(total_len > max_buf, H3Error::FrameTooLarge);
            self.check_stream_buf_cap(0, total_len)?;
            let mut head_sent = 0usize;
            while head_sent < head.len() {
                match transport.send_bidi_stream(stream_id, &head[head_sent..], fin && tail.is_empty()) {
                    Ok(0) => {
                        bail_if!(head_sent == 0 && error_on_zero_fresh, H3Error::BufferTooSmall);
                        let mut q = CursorBuf::default();
                        q.append(&head[head_sent..], max_buf)?;
                        if !tail.is_empty() { q.append(tail, max_buf)?; }
                        self.bidi_out.insert_and_enqueue(stream_id, PendingBidiOut { buf: q, fin, in_prio_queue: false, queued_urgency: 0, prev: None, next: None }, urgency);
                        return Ok(head_sent);
                    }
                    Ok(n) => head_sent = head_sent.saturating_add(n).min(head.len()),
                    Err(_) => return Err(H3Error::ConnectionClosed),
                }
            }
            let mut tail_sent = 0usize;
            while tail_sent < tail.len() {
                match transport.send_bidi_stream(stream_id, &tail[tail_sent..], fin) {
                    Ok(0) => {
                        bail_if!(head_sent == 0 && tail_sent == 0 && error_on_zero_fresh, H3Error::BufferTooSmall);
                        let mut q = CursorBuf::default();
                        q.append(&tail[tail_sent..], max_buf)?;
                        self.bidi_out.insert_and_enqueue(stream_id, PendingBidiOut { buf: q, fin, in_prio_queue: false, queued_urgency: 0, prev: None, next: None }, urgency);
                        break;
                    }
                    Ok(n) => tail_sent = tail_sent.saturating_add(n).min(tail.len()),
                    Err(_) => return Err(H3Error::ConnectionClosed),
                }
            }
            if fin && head_sent == head.len() && tail_sent == tail.len() { self.conn.clear_stream_priority(stream_id); }
            Ok(head_sent + tail_sent)
        }
        /// Flushes all outbound bytes queued under QUIC flow-control backpressure across Control, QPACK,
        /// and bidirectional streams (scheduled in RFC 9218 urgency order with incremental round-robin).
        pub fn flush_pending<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            let mut total = 0usize;
            if let Some(id) = self.local_control_stream_id { total += Self::flush_uni_queue(transport, id, &mut self.pending_control_out)?; }
            if let Some(id) = self.local_qpack_encoder_stream_id { total += Self::flush_uni_queue(transport, id, &mut self.pending_encoder_out)?; }
            if self.local_qpack_decoder_stream_id.is_some() { total += self.flush_decoder_out_inner(transport)?; }
            total += self.bidi_out.flush_all(transport, &mut self.conn)?;
            Ok(total)
        }
        fn flush_decoder_out_inner<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            let Some(id) = self.local_qpack_decoder_stream_id else { return Ok(0) };
            let (mut total, ack, max_out) = (Self::flush_uni_queue(transport, id, &mut self.pending_decoder_out)?, self.conn.take_decoder_stream_bytes(), self.max_qpack_buf());
            if !ack.is_empty() {
                if !self.local_qpack_decoder_opened {
                    if self.pending_decoder_out.len() >= max_out { self.conn.restore_decoder_stream_bytes(ack); return Ok(total); }
                    let mut hdr = [0u8; 8]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr); let _ = UniStreamType::QpackDecoder.encode(&mut sink);
                    let _ = self.pending_decoder_out.append(sink.as_slice(), max_out); self.local_qpack_decoder_opened = true;
                }
                let mut off = ack.len().min(max_out.saturating_sub(self.pending_decoder_out.len()));
                if off > 0 { let _ = self.pending_decoder_out.append(&ack[..off], max_out); }
                total += Self::flush_uni_queue(transport, id, &mut self.pending_decoder_out)?;
                if off < ack.len() && self.pending_decoder_out.is_empty() {
                    while off < ack.len() { match transport.send_uni_stream(id, &ack[off..]) { Ok(0) => break, Ok(n) => { let a = n.min(ack.len() - off); off += a; total += a; } Err(_) => { self.conn.restore_decoder_stream_bytes(ack[off..].to_vec()); return Err(H3Error::ConnectionClosed); } } }
                    if off < ack.len() { let take = (ack.len() - off).min(max_out); if take > 0 { let _ = self.pending_decoder_out.append(&ack[off..off + take], max_out); off += take; } }
                }
                if off < ack.len() { self.conn.restore_decoder_stream_bytes(ack[off..].to_vec()); }
            }
            Ok(total)
        }
        fn flush_decoder_out<T: QuicTransport>(&mut self, transport: &mut T) -> Result<(), H3Error> { self.flush_decoder_out_inner(transport).map(|_| ()) }
        fn drain_buffered<F: FnMut(&[u8]) -> (usize, Option<H3Error>)>(buf: &mut CursorBuf, data: &[u8], max_buf: usize, mut drain: F) -> Result<(), H3Error> {
            if buf.is_empty() { let (pos, err) = drain(data); if err.is_none() && pos < data.len() { buf.append(&data[pos..], max_buf)?; } return err.map_or(Ok(()), Err); }
            buf.append(data, max_buf)?; let (pos, err) = drain(buf.as_slice()); if pos > 0 { buf.consume(pos); } err.map_or(Ok(()), Err)
        }
        fn feed_control_chunk<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, data: &[u8], on_event: &mut F) -> Result<(), H3Error> {
            let (max_buf, mut buf) = (self.max_frame_buf(), core::mem::take(&mut self.control_buf));
            let res = Self::drain_buffered(&mut buf, data, max_buf, |slice| {
                let mut pos = 0;
                while pos < slice.len() { match self.conn.feed_control_frame(&slice[pos..]) { Ok((ev, n)) => { on_event(ev, &self.conn); pos += n; } Err(H3Error::Incomplete) => return (pos, None), Err(e) => return (pos, Some(e)) } }
                (pos, None)
            });
            self.control_buf = buf; res
        }
        fn feed_qpack_stream(is_encoder: bool, conn: &mut H3Connection, buf: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
            Self::drain_buffered(buf, data, max_buf, |s| match if is_encoder { conn.feed_qpack_encoder_stream(s) } else { conn.feed_qpack_decoder_stream(s) } { Ok(n) => (n, None), Err(e) => (0, Some(e)) })
        }
        fn check_uni_limit<T: QuicTransport>(&self, transport: &mut T, stream_id: u64, is_new: bool) -> Result<(), H3Error> {
            if is_new && self.tracked_uni_stream_count() >= self.conn.config().max_uni_streams { let _ = transport.stop_sending(stream_id, H3ErrorCode::NoError); return Err(H3Error::MaxConcurrentStreamsExceeded); }
            Ok(())
        }
        fn handle_uni_data<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, stream_id: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            let (ty, pos) = if let Some(ty) = self.known_uni_type(stream_id) { (ty, 0) } else {
                let pending = self.pending_uni_types.remove(stream_id);
                if pending.is_none() && data.is_empty() { return Ok(()); }
                let (mut hdr, prev_len) = pending.unwrap_or(([0u8; 8], 0));
                let take = data.len().min(8 - prev_len as usize);
                hdr[prev_len as usize..prev_len as usize + take].copy_from_slice(&data[..take]);
                let total = prev_len as usize + take;
                match self.conn.open_uni_stream(stream_id, &hdr[..total]) {
                    Ok((ty, consumed)) => { if !ty.is_critical() && !fin { self.check_uni_limit(transport, stream_id, pending.is_none())?; self.unknown_uni_streams.insert(stream_id); } (ty, consumed.saturating_sub(prev_len as usize)) }
                    Err(H3Error::Incomplete) if !fin => { self.check_uni_limit(transport, stream_id, pending.is_none())?; self.pending_uni_types.insert(stream_id, (hdr, total as u8)); return Ok(()); }
                    Err(H3Error::Incomplete) => return Err(H3Error::FrameError),
                    Err(e) => { if e == H3Error::StreamCreationError { let _ = transport.stop_sending(stream_id, H3ErrorCode::StreamCreationError); } return Err(e); }
                }
            };
            let rem = &data[pos..];
            if !rem.is_empty() {
                match ty {
                    UniStreamType::Control => self.feed_control_chunk(rem, on_event)?,
                    UniStreamType::QpackEncoder => {
                        let max_buf = self.max_qpack_buf();
                        Self::feed_qpack_stream(true, &mut self.conn, &mut self.qpack_enc_buf, rem, max_buf)?;
                        let mut unblocked_ids = core::mem::take(&mut self.unblocked_buf);
                        unblocked_ids.clear();
                        while let Some((sid, res)) = self.conn.poll_unblocked_with_stream() {
                            match res { Ok(ev) => { on_event(ev, &self.conn); if self.bidi_in.contains(sid) { unblocked_ids.push(sid); } } Err(e) if e.is_stream_error() => self.isolate_bidi_stream_error(transport, sid, e), Err(e) => { self.unblocked_buf = unblocked_ids; return Err(e); } }
                        }
                        for &sid in &unblocked_ids {
                            if let Some(st) = self.bidi_in.remove(sid) {
                                let pfin = st.pending_fin;
                                if let Err(e) = self.drain_bidi_state(sid, st, &[], pfin, on_event) { if e.is_stream_error() { self.isolate_bidi_stream_error(transport, sid, e); } else { self.unblocked_buf = unblocked_ids; return Err(e); } }
                            }
                        }
                        self.unblocked_buf = unblocked_ids;
                        self.conn.emit_qpack_insert_count_increment();
                    }
                    UniStreamType::QpackDecoder => Self::feed_qpack_stream(false, &mut self.conn, &mut self.qpack_dec_buf, rem, MAX_QPACK_DECODER_BUF)?,
                    UniStreamType::Push | UniStreamType::Unknown(_) => {}
                }
            }
            if fin { self.conn.close_uni_stream(stream_id)?; self.release_uni_stream(stream_id); }
            Ok(())
        }
        fn drain_bidi_slice<F: FnMut(H3Event<'_>, &H3Connection)>(conn: &mut H3Connection, stream_id: u64, slice: &[u8], fin: bool, remaining_data: &mut u64, on_event: &mut F) -> Result<(usize, bool), H3Error> {
            let (max_payload, mut pos) = (conn.config().max_frame_payload_size as u64, 0usize);
            while pos < slice.len() {
                if *remaining_data > 0 {
                    let take = ((slice.len() - pos) as u64).min(*remaining_data) as usize;
                    *remaining_data -= take as u64;
                    on_event(conn.feed_request_data_chunk(stream_id, &slice[pos..pos + take], fin && (pos + take == slice.len()) && *remaining_data == 0)?, conn);
                    pos += take;
                    continue;
                }
                let (hdr, hdr_len) = match H3FrameHeader::decode(&slice[pos..]) { Ok(v) => v, Err(H3Error::Incomplete) => return Ok((pos, false)), Err(e) => return Err(e) };
                if hdr.frame_type == H3FrameType::Data {
                    bail_if!(hdr.length > max_payload, H3Error::FrameTooLarge);
                    pos += hdr_len;
                    if hdr.length == 0 { on_event(conn.feed_request_data_chunk(stream_id, &[], fin && pos == slice.len())?, conn); } else { *remaining_data = hdr.length; }
                    continue;
                }
                if !matches!(hdr.frame_type, H3FrameType::Headers | H3FrameType::Unknown(_)) { return Err(H3Error::FrameUnexpected); }
                let payload_len = usize::try_from(hdr.length).map_err(|_| H3Error::FrameTooLarge)?;
                bail_if!(payload_len as u64 > max_payload, H3Error::FrameTooLarge);
                let total = hdr_len.checked_add(payload_len).ok_or(H3Error::FrameTooLarge)?;
                if slice.len() - pos < total { return Ok((pos, false)); }
                let ev = conn.feed_request_frame_parsed(stream_id, hdr.frame_type, &slice[pos + hdr_len..pos + total], fin && pos + total == slice.len())?;
                let blocked = matches!(ev, H3Event::HeadersBlocked { .. });
                on_event(ev, conn); pos += total; if blocked { return Ok((pos, true)); }
            }
            Ok((pos, false))
        }
        fn drain_bidi_state<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, mut st: BidiStreamState, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            let max_buf = self.max_frame_buf();
            if self.conn.is_stream_blocked(stream_id) {
                if !data.is_empty() { self.check_stream_buf_cap(st.buf.len(), data.len()).and_then(|()| st.buf.append(data, max_buf)).inspect_err(|_| self.conn.reset_request_stream(stream_id))?; }
                st.pending_fin |= fin; self.bidi_in.insert(stream_id, st, self.conn.has_active_stream(stream_id)); return Ok(());
            }
            let use_buf = !st.buf.is_empty();
            if use_buf { self.check_stream_buf_cap(st.buf.len(), data.len()).and_then(|()| st.buf.append(data, max_buf)).inspect_err(|_| self.conn.reset_request_stream(stream_id))?; }
            let had_data = !data.is_empty() || use_buf;
            let (pos, blocked) = Self::drain_bidi_slice(&mut self.conn, stream_id, if use_buf { st.buf.as_slice() } else { data }, fin, &mut st.remaining_data, on_event).inspect_err(|_| self.conn.reset_request_stream(stream_id))?;
            if use_buf { st.buf.consume(pos); } else if pos < data.len() { self.check_stream_buf_cap(0, data.len() - pos).and_then(|()| st.buf.append(&data[pos..], max_buf)).inspect_err(|_| self.conn.reset_request_stream(stream_id))?; }
            if blocked { st.pending_fin = fin; self.bidi_in.insert(stream_id, st, self.conn.has_active_stream(stream_id)); return Ok(()); }
            if !st.buf.is_empty() || st.remaining_data > 0 { if fin { self.conn.reset_request_stream(stream_id); return Err(H3Error::FrameError); } self.bidi_in.insert(stream_id, st, self.conn.has_active_stream(stream_id)); }
            else if fin && !had_data { self.conn.finish_request_stream(stream_id)?; }
            Ok(())
        }
        fn handle_bidi_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, stream_id: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            let st = match self.bidi_in.remove(stream_id) { Some(st) => st, None => { bail_if!(!self.conn.has_active_stream(stream_id) && self.conn.active_stream_count() + self.bidi_in.unstarted_count() >= self.conn.config().max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded); BidiStreamState::default() } };
            self.drain_bidi_state(stream_id, st, data, fin, on_event)
        }
        fn isolate_bidi_stream_error<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, err: H3Error) { self.reset_bidi_stream(stream_id); let code = err.h3_error_code(); let _ = transport.reset_stream(stream_id, code); let _ = transport.stop_sending(stream_id, code); }
        /// Processes a [`TransportEvent`], invoking `on_event` for every decoded [`H3Event`],
        /// flushing any generated QPACK decoder instructions, and propagating connection-level
        /// errors to `close_connection` and stream-level errors to `reset_stream` / `stop_sending`.
        pub fn process_event<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, event: TransportEvent<'_>, mut on_event: F) -> Result<(), H3Error> {
            let mut err_stream_id = None;
            let res = match event {
                TransportEvent::UniStreamClosed { stream_id } => self.conn.close_uni_stream(stream_id).map(|()| self.release_uni_stream(stream_id)),
                TransportEvent::UniStreamData { stream_id, data, fin } => { let r = self.handle_uni_data(transport, stream_id, data, fin, &mut on_event); r.and(self.flush_decoder_out(transport)) }
                TransportEvent::BidiStreamData { stream_id, data, fin } => { err_stream_id = Some(stream_id); self.handle_bidi_data(stream_id, data, fin, &mut on_event) }
                TransportEvent::BidiStreamReset { stream_id, error_code } => { self.bidi_in.remove(stream_id); self.bidi_out.remove(stream_id); let ev = self.conn.on_stream_reset(stream_id, error_code); on_event(ev, &self.conn); self.flush_decoder_out(transport) }
                TransportEvent::Datagram { data } => self.conn.feed_datagram(data).map(|ev| on_event(ev, &self.conn)),
                TransportEvent::HandshakeAlpn { alpn } => self.conn.lifecycle_mut().on_handshake_alpn(alpn),
                TransportEvent::HandshakeConfirmed => self.conn.lifecycle_mut().confirm_handshake(),
                TransportEvent::AddressValidated => { self.conn.lifecycle_mut().validate_address(); Ok(()) }
                TransportEvent::ZeroRttPacket { header } => self.conn.lifecycle_mut().on_zero_rtt_packet(&header),
                TransportEvent::ConnectionClose { frame } => { self.conn.lifecycle_mut().on_connection_close(&frame); Ok(()) }
                TransportEvent::StatelessReset => { self.conn.lifecycle_mut().on_stateless_reset(); Ok(()) }
            };
            if let Err(e) = res {
                if let Some(sid) = err_stream_id.filter(|_| e.is_stream_error()) {
                    self.isolate_bidi_stream_error(transport, sid, e);
                    self.flush_decoder_out(transport)?;
                } else if e.is_connection_error() && e != H3Error::ConnectionClosed {
                    let _ = transport.close_connection(e.h3_error_code(), &[]);
                }
                return Err(e);
            }
            if err_stream_id.is_some() { self.flush_decoder_out(transport)?; }
            Ok(())
        }
        /// Sends `STOP_SENDING` for a non-critical peer unidirectional stream and releases its tracked slot.
        pub fn stop_sending_uni_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, error_code: H3ErrorCode) -> Result<(), H3Error> { self.conn.close_uni_stream(stream_id)?; self.release_uni_stream(stream_id); transport.stop_sending(stream_id, error_code).map_err(|_| H3Error::ConnectionClosed) }
        /// Opens the local HTTP/3 Control unidirectional stream (`stream_id`) and sends the initial `SETTINGS` frame.
        pub fn open_local_control_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64) -> Result<usize, H3Error> { self.tx_wire_buf.clear(); self.conn.encode_local_control_stream(&mut self.tx_wire_buf)?; self.local_control_stream_id = Some(stream_id); let max_buf = self.max_frame_buf(); Self::send_or_queue_uni(transport, stream_id, &mut self.pending_control_out, &self.tx_wire_buf, max_buf) }
        fn send_control_frame<T: QuicTransport, F: FnOnce(&mut H3Connection, &mut Vec<u8>) -> Result<usize, H3Error>>(&mut self, transport: &mut T, encode: F) -> Result<usize, H3Error> { let ctrl_id = self.local_control_stream_id.ok_or(H3Error::IdError)?; self.tx_wire_buf.clear(); encode(&mut self.conn, &mut self.tx_wire_buf)?; let max_buf = self.max_frame_buf(); Self::send_or_queue_uni(transport, ctrl_id, &mut self.pending_control_out, &self.tx_wire_buf, max_buf) }
        /// Sends a graceful `GOAWAY` frame on the local Control stream, enforcing monotonic IDs.
        pub fn send_goaway<T: QuicTransport>(&mut self, transport: &mut T, id: u64) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, buf| c.encode_goaway(id, buf)) }
        /// Sends RFC 9114 §5.2 Phase-1 graceful `GOAWAY` on the local Control stream.
        pub fn send_graceful_goaway_initial<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, buf| c.encode_graceful_goaway_initial(buf)) }
        /// Sends RFC 9114 §5.2 Phase-2 graceful `GOAWAY` on the local Control stream.
        pub fn send_graceful_goaway_final<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, buf| c.encode_graceful_goaway_final(buf)) }
        /// Sends an RFC 9218 `PRIORITY_UPDATE` frame on the local Control stream (client role only).
        pub fn send_priority_update<T: QuicTransport>(&mut self, transport: &mut T, is_push: bool, element_id: u64, priority_field_value: &[u8]) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, buf| c.encode_priority_update(is_push, element_id, priority_field_value, buf)) }
        /// Encodes and sends an RFC 9297 HTTP/3 Datagram associated with client-initiated bidirectional `stream_id`.
        pub fn send_datagram<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, payload: &[u8]) -> Result<usize, H3Error> {
            bail_if!(self.conn.lifecycle().is_closed(), H3Error::ConnectionClosed);
            bail_if!(self.conn.lifecycle().app_data_level().is_none(), H3Error::InvalidEncryptionState);
            bail_if!(!self.conn.h3_datagram_enabled(), H3Error::SettingsError);
            self.tx_wire_buf.clear(); encode_h3_datagram(stream_id, payload, &mut self.tx_wire_buf)?;
            if let Some(max_dg) = transport.max_datagram_size() { bail_if!(self.tx_wire_buf.len() > max_dg, H3Error::FrameTooLarge); }
            transport.send_datagram(&self.tx_wire_buf).map_err(|_| H3Error::ConnectionClosed)
        }
        fn prepare_qpack_encoder_stream(&mut self) -> Option<u64> {
            let enc_id = self.local_qpack_encoder_stream_id?; if self.pending_encoder_out.len() >= self.max_qpack_buf() { return None; }
            self.tx_enc_buf.clear(); if !self.local_qpack_encoder_opened { let _ = UniStreamType::QpackEncoder.encode(&mut self.tx_enc_buf); }
            let cap = usize::try_from(self.conn.peer_settings().qpack_max_table_capacity).unwrap_or(usize::MAX).min(self.conn.config().qpack_max_table_capacity);
            if cap != self.conn.encoder().dynamic_table().max_capacity() || (self.conn.encoder().needs_capacity_announcement() && (cap > 0 || self.local_qpack_encoder_opened)) {
                self.conn.encoder_mut().set_max_table_capacity(cap, if cap > 0 || self.local_qpack_encoder_opened { Some(&mut self.tx_enc_buf) } else { None });
            }
            Some(enc_id)
        }
        fn flush_qpack_encoder_stream<T: QuicTransport>(&mut self, transport: &mut T, enc_id: Option<u64>) -> Result<(), H3Error> {
            let Some(id) = enc_id else { return Ok(()) }; if self.tx_enc_buf.is_empty() || (!self.local_qpack_encoder_opened && self.tx_enc_buf.len() <= 1) { return Ok(()); }
            self.local_qpack_encoder_opened = true; let cap = self.max_qpack_buf().max(self.pending_encoder_out.len().saturating_add(self.tx_enc_buf.len()));
            Self::send_or_queue_uni(transport, id, &mut self.pending_encoder_out, &self.tx_enc_buf, cap)?; Ok(())
        }
        fn send_headers_inner<T: QuicTransport, F: FnOnce(&mut H3Connection, &mut Vec<u8>, Option<&mut Vec<u8>>) -> Result<usize, H3Error>>(&mut self, transport: &mut T, stream_id: u64, body: Option<&[u8]>, fin: bool, encode: F) -> Result<usize, H3Error> {
            const SMALL_COALESCE_LIMIT: usize = 256;
            bail_if!(self.bidi_out.has_queued_fin(stream_id), H3Error::FrameUnexpected);
            let enc_id = self.prepare_qpack_encoder_stream(); self.tx_wire_buf.clear();
            encode(&mut self.conn, &mut self.tx_wire_buf, enc_id.map(|_| &mut self.tx_enc_buf))?;
            let tail = match body.filter(|p| !p.is_empty()) {
                Some(payload) if payload.len() <= SMALL_COALESCE_LIMIT => { self.conn.encode_data(payload, &mut self.tx_wire_buf)?; &[] }
                Some(payload) => { H3FrameHeader { frame_type: H3FrameType::Data, length: payload.len() as u64 }.encode(&mut self.tx_wire_buf)?; payload }
                None => &[],
            };
            self.flush_qpack_encoder_stream(transport, enc_id)?;
            let wire = core::mem::take(&mut self.tx_wire_buf);
            let res = self.send_or_queue_bidi_parts(transport, stream_id, &wire, tail, fin, false);
            self.tx_wire_buf = wire; res
        }
        define_send_hdr_methods! {
            "Encodes and sends a `HEADERS` frame on bidirectional `stream_id`." => send_headers(headers: &[(&[u8], &[u8])], fin: bool) => (None, fin, encode_headers, headers);
            "Encodes and sends a `HEADERS` frame on bidirectional `stream_id` with per-header [`IndexingMode`] controls." => send_headers_with_modes(headers: &[(&[u8], &[u8], IndexingMode)], fin: bool) => (None, fin, encode_headers_with_modes, headers);
            "Encodes an HTTP/3 request (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id` (client role only)." => send_request(@role Client, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) => (body, fin, encode_headers, headers);
            "Encodes an HTTP/3 request with per-header [`IndexingMode`] controls and sends it on `stream_id` (client role only)." => send_request_with_modes(@role Client, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) => (body, fin, encode_headers_with_modes, headers);
            "Encodes an HTTP/3 response (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id` (server role only)." => send_response(@role Server, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) => (body, fin, encode_trailers, headers);
            "Encodes an HTTP/3 response with per-header [`IndexingMode`] controls and sends it on `stream_id` (server role only)." => send_response_with_modes(@role Server, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) => (body, fin, encode_trailers_with_modes, headers);
            "Sends a trailing `HEADERS` frame on `stream_id` with `FIN = true`." => send_trailers(trailers: &[(&[u8], &[u8])]) => (None, true, encode_trailers, trailers);
            "Sends a trailing `HEADERS` frame on `stream_id` with per-header [`IndexingMode`] controls and `FIN = true`." => send_trailers_with_modes(trailers: &[(&[u8], &[u8], IndexingMode)]) => (None, true, encode_trailers_with_modes, trailers);
        }
        /// Sends a streaming `DATA` frame chunk on `stream_id` without copying `payload` into an intermediate heap staging buffer
        /// (or sends an empty `FIN` if `payload` is empty and `fin == true`).
        pub fn send_data<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
            const SMALL_COALESCE_LIMIT: usize = 256;
            bail_if!(self.conn.lifecycle().is_closed(), H3Error::ConnectionClosed); bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError);
            if payload.is_empty() { return self.send_or_queue_bidi_parts(transport, stream_id, &[], &[], fin, false); }
            if payload.len() <= SMALL_COALESCE_LIMIT {
                let mut stack_buf = [0u8; SMALL_COALESCE_LIMIT + 16];
                let mut sink = marbhttp_header_secure::SliceSink::new(&mut stack_buf);
                self.conn.encode_data(payload, &mut sink)?;
                return self.send_or_queue_bidi_parts(transport, stream_id, sink.as_slice(), &[], fin, true);
            }
            let mut hdr = [0u8; 16];
            let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr);
            H3FrameHeader { frame_type: H3FrameType::Data, length: payload.len() as u64 }.encode(&mut sink)?;
            self.send_or_queue_bidi_parts(transport, stream_id, sink.as_slice(), payload, fin, true)
        }
        /// Resets `stream_id` locally and notifies `transport` with `error_code`, flushing any QPACK cancellation.
        pub fn reset_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, error_code: H3ErrorCode) -> Result<(), H3Error> { self.reset_bidi_stream(stream_id); self.flush_decoder_out(transport)?; transport.reset_stream(stream_id, error_code).map_err(|_| H3Error::ConnectionClosed) }
    }

    /// Minimal [`QuicTransport`] adapter wrapping a mutable [`tokio_quiche::quic::QuicheConnection`] with O(1) stream dispatch.
    #[cfg(feature = "tokio-quiche")] pub struct TokioQuicheTransport<'a> { conn: &'a mut tokio_quiche::quic::QuicheConnection }
    #[cfg(feature = "tokio-quiche")] impl core::fmt::Debug for TokioQuicheTransport<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("TokioQuicheTransport").field("is_established", &self.conn.is_established()).field("is_closed", &self.conn.is_closed()).finish_non_exhaustive()
        }
    }
    #[cfg(feature = "tokio-quiche")] impl<'a> TokioQuicheTransport<'a> {
        /// Wraps a mutable `tokio-quiche` connection handle.
        #[inline] pub fn new(conn: &'a mut tokio_quiche::quic::QuicheConnection) -> Self { Self { conn } }
        /// Returns a shared reference to the underlying `tokio-quiche` connection.
        #[inline] pub fn connection(&self) -> &tokio_quiche::quic::QuicheConnection { self.conn }
        /// Returns a mutable reference to the underlying `tokio-quiche` connection.
        #[inline] pub fn connection_mut(&mut self) -> &mut tokio_quiche::quic::QuicheConnection { self.conn }
        /// Synchronizes QUIC handshake/ALPN/0-RTT/close lifecycle state from `tokio-quiche` into `driver`.
        pub fn sync_lifecycle(&mut self, driver: &mut H3TransportDriver) -> Result<(), H3Error> {
            if self.conn.is_closed() {
                if !driver.connection().lifecycle().is_closed() {
                    let frame = match self.conn.peer_error().or_else(|| self.conn.local_error()) {
                        Some(pe) if pe.is_app => ConnectionCloseFrame::Application { error_code: pe.error_code, reason: &pe.reason },
                        Some(pe) => ConnectionCloseFrame::Transport { error_code: pe.error_code, frame_type: 0, reason: &pe.reason },
                        None => ConnectionCloseFrame::Application { error_code: H3ErrorCode::NoError.as_u64(), reason: &[] },
                    };
                    driver.connection_mut().lifecycle_mut().on_connection_close(&frame);
                }
                return Ok(());
            }
            let alpn = self.conn.application_proto();
            if !alpn.is_empty() && !driver.connection().lifecycle().alpn_h3_negotiated() { driver.connection_mut().lifecycle_mut().on_handshake_alpn(alpn)?; }
            if !self.conn.is_established() && self.conn.is_in_early_data() && !driver.connection().lifecycle().zero_rtt_accepted() {
                driver.connection_mut().lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: crate::quic::QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 })?;
            }
            if self.conn.is_established() && !driver.connection().lifecycle().handshake_confirmed() { driver.connection_mut().lifecycle_mut().confirm_handshake()?; }
            Ok(())
        }
        /// Drains all currently queued inbound QUIC `DATAGRAM` frames into `driver` using `scratch`.
        pub fn poll_datagrams<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, scratch: &mut [u8], mut on_event: F) -> Result<(), H3Error> {
            bail_if!(scratch.is_empty(), H3Error::BufferTooSmall);
            loop {
                match self.conn.dgram_recv(scratch) {
                    Ok(len) => if let Err(e) = driver.process_event(self, TransportEvent::Datagram { data: &scratch[..len] }, &mut on_event) { if e.is_connection_error() { return Err(e); } }
                    Err(tokio_quiche::quiche::Error::Done) => break,
                    Err(tokio_quiche::quiche::Error::BufferTooShort) => return Err(H3Error::BufferTooSmall),
                    Err(_) => return Err(H3Error::ConnectionClosed),
                }
            }
            Ok(())
        }
        /// Drains all currently readable QUIC streams and inbound datagrams into `driver` using `scratch`, syncing lifecycle state and isolating single-stream errors.
        pub fn poll_readable<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, scratch: &mut [u8], mut on_event: F) -> Result<(), H3Error> {
            bail_if!(scratch.is_empty(), H3Error::BufferTooSmall); self.sync_lifecycle(driver)?; self.poll_datagrams(driver, scratch, &mut on_event)?;
            for stream_id in self.conn.readable() {
                let is_uni = (stream_id & 0x02) != 0;
                loop { match self.conn.stream_recv(stream_id, scratch) {
                    Ok((len, fin)) => { let ev = if is_uni { TransportEvent::UniStreamData { stream_id, data: &scratch[..len], fin } } else { TransportEvent::BidiStreamData { stream_id, data: &scratch[..len], fin } }; match driver.process_event(self, ev, &mut on_event) { Ok(()) => if fin { break; }, Err(e) if e.is_stream_error() => break, Err(e) => return Err(e) } }
                    Err(tokio_quiche::quiche::Error::Done) => break,
                    Err(tokio_quiche::quiche::Error::StreamReset(code) | tokio_quiche::quiche::Error::StreamStopped(code)) => { let ev = if is_uni { TransportEvent::UniStreamClosed { stream_id } } else { TransportEvent::BidiStreamReset { stream_id, error_code: H3ErrorCode::from_u64(code) } }; if let Err(e) = driver.process_event(self, ev, &mut on_event) { if e.is_connection_error() { return Err(e); } } break; }
                    Err(_) => break,
                } }
            }
            Ok(())
        }
    }
    #[cfg(feature = "tokio-quiche")] impl QuicTransport for TokioQuicheTransport<'_> {
        type Error = tokio_quiche::quiche::Error;
        #[inline] fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> { match self.conn.stream_send(stream_id, data, false) { Ok(n) => Ok(n), Err(tokio_quiche::quiche::Error::Done) => Ok(0), Err(e) => Err(e) } }
        #[inline] fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
            if data.is_empty() && !fin { return Ok(0); }
            match self.conn.stream_send(stream_id, data, fin) { Ok(n) => Ok(n), Err(tokio_quiche::quiche::Error::Done) => Ok(0), Err(tokio_quiche::quiche::Error::StreamStopped(_)) => Ok(data.len()), Err(e) => Err(e) }
        }
        #[inline] fn send_bidi_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> {
            match self.conn.stream_send(stream_id, &[], true) { Ok(_) | Err(tokio_quiche::quiche::Error::StreamStopped(_)) => Ok(true), Err(tokio_quiche::quiche::Error::Done) => Ok(false), Err(e) => Err(e) }
        }
        #[inline] fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error> { match self.conn.close(true, error_code.as_u64(), reason) { Ok(()) | Err(tokio_quiche::quiche::Error::Done) => Ok(()), Err(e) => Err(e) } }
        #[inline] fn reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> { match self.conn.stream_shutdown(stream_id, tokio_quiche::quiche::Shutdown::Write, error_code.as_u64()) { Ok(()) | Err(tokio_quiche::quiche::Error::Done) => Ok(()), Err(e) => Err(e) } }
        #[inline] fn stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> { match self.conn.stream_shutdown(stream_id, tokio_quiche::quiche::Shutdown::Read, error_code.as_u64()) { Ok(()) | Err(tokio_quiche::quiche::Error::Done) => Ok(()), Err(e) => Err(e) } }
        #[inline] fn send_datagram(&mut self, data: &[u8]) -> Result<usize, Self::Error> { match self.conn.dgram_send(data) { Ok(()) => Ok(data.len()), Err(tokio_quiche::quiche::Error::Done) => Ok(0), Err(e) => Err(e) } }
        #[inline] fn max_datagram_size(&self) -> Option<usize> { self.conn.dgram_max_writable_len() }
    }
}
