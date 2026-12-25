//! QUIC transport integration layer (`QuicTransport`, `H3TransportDriver`, and optional `TokioQuicheTransport`)
//! with invariant-preserving buffer accounting, RFC 9218 O(1) priority scheduling, and backpressure retention.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{IntMap, IntSet, IntrusiveLink, UrgencyBuckets};
use marbhttp_header_secure::{sfv, ByteSink, SinkOverflow};
#[cfg(feature = "tokio-quiche")]
use tokio_quiche::quiche::{Error as Qe, Shutdown as Qs};

use crate::conn::{H3Connection, H3Event, H3Role};
use crate::error::{H3Error, H3ErrorCode};
use crate::frame::{encode_capsule, encode_h3_datagram, encode_webtransport_bidi_header, encode_webtransport_uni_header, Capsule, H3FrameHeader, H3FrameType, H3Priority, UniStreamType};
use crate::qpack::{IndexingMode, QpackDecoderInstruction};
use crate::quic::{ConnectionCloseFrame, QuicPacketHeader};
use crate::varint::varint_len;

compact_items! {
    const FRAME_HEADER_OVERHEAD: usize = 16; const MAX_QPACK_DECODER_BUF: usize = 1024;
    const OUT_PHASE_INFO: u8 = 1; const OUT_PHASE_HEADERS: u8 = 2; const OUT_PHASE_FINISHED: u8 = 3;
    #[derive(Clone, Copy, Debug, Default)] struct OutStreamState { phase: u8, expected_body: Option<u64>, sent_body: u64 }
    #[derive(Clone, Debug, Default)] struct CursorBuf { buf: Vec<u8>, pos: usize }
    impl CursorBuf {
        #[inline] fn as_slice(&self) -> &[u8] { &self.buf[self.pos..] } #[inline] fn len(&self) -> usize { self.buf.len() - self.pos } #[inline] fn is_empty(&self) -> bool { self.pos == self.buf.len() } #[inline] fn clear(&mut self) { self.buf.clear(); self.pos = 0; }
        #[inline] fn compact(&mut self) { if self.pos > 0 { let rem = self.len(); self.buf.copy_within(self.pos.., 0); self.buf.truncate(rem); self.pos = 0; } }
        #[inline] fn consume(&mut self, n: usize) { self.pos = self.pos.saturating_add(n).min(self.buf.len()); if self.pos == self.buf.len() { self.clear(); } else if self.pos >= 4096 && self.pos * 2 >= self.buf.len() { self.compact(); } }
        #[inline] fn append(&mut self, data: &[u8], max_buf: usize) -> Result<(), H3Error> { bail_if!(self.len().saturating_add(data.len()) > max_buf, H3Error::FrameTooLarge); if self.pos > 0 && self.buf.len().saturating_add(data.len()) > max_buf { self.compact(); } self.buf.extend_from_slice(data); Ok(()) }
    }
    #[derive(Clone, Debug, Default)] struct BidiStreamState { buf: CursorBuf, remaining_data: u64, pending_fin: bool, counted_unstarted: bool }
    #[derive(Clone, Debug, Default)] struct PendingBidiOut { buf: CursorBuf, fin: bool, in_prio_queue: bool, queued_urgency: u8, link: IntrusiveLink<u64> }
    #[derive(Clone, Debug, Default)] struct BidiInTable { streams: IntMap<BidiStreamState>, unstarted: usize, total_bytes: usize }
    impl BidiInTable {
        #[inline] const fn unstarted_count(&self) -> usize { self.unstarted } #[inline] const fn total_bytes(&self) -> usize { self.total_bytes } #[inline] fn contains(&self, sid: u64) -> bool { self.streams.contains_key(sid) }
        #[inline] fn insert(&mut self, sid: u64, mut st: BidiStreamState, is_active: bool) { st.counted_unstarted = !is_active; if !is_active { self.unstarted += 1; } self.total_bytes = self.total_bytes.saturating_add(st.buf.len()); if let Some(prev) = self.streams.insert(sid, st) { if prev.counted_unstarted { self.unstarted = self.unstarted.saturating_sub(1); } self.total_bytes = self.total_bytes.saturating_sub(prev.buf.len()); } }
        #[inline] fn remove(&mut self, sid: u64) -> Option<BidiStreamState> { let prev = self.streams.remove(sid)?; if prev.counted_unstarted { self.unstarted = self.unstarted.saturating_sub(1); } self.total_bytes = self.total_bytes.saturating_sub(prev.buf.len()); Some(prev) }
    }
    struct BoundedVecSink<'a> { buf: &'a mut Vec<u8>, limit: usize }
    impl ByteSink for BoundedVecSink<'_> { #[inline] fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> { if self.buf.len() >= self.limit { return Err(SinkOverflow); } self.buf.push(b); Ok(()) } #[inline] fn try_extend_from_slice(&mut self, s: &[u8]) -> Result<(), SinkOverflow> { if self.buf.len().saturating_add(s.len()) > self.limit { return Err(SinkOverflow); } self.buf.extend_from_slice(s); Ok(()) } #[inline] fn len(&self) -> usize { self.buf.len() } #[inline] fn truncate(&mut self, len: usize) { self.buf.truncate(len); } #[inline] fn reserve(&mut self, n: usize) { self.buf.reserve(n.min(self.limit.saturating_sub(self.buf.len()))); } }
    #[inline] fn accum_prefix<const N: usize>(prev: ([u8; N], u8), data: &[u8]) -> ([u8; N], usize, usize) { let (mut hdr, prev_len) = (prev.0, prev.1 as usize); let take = data.len().min(N - prev_len); hdr[prev_len..prev_len + take].copy_from_slice(&data[..take]); (hdr, prev_len, prev_len + take) }
    fn merge_priority_header(mut base: H3Priority, input: &[u8]) -> Option<H3Priority> {
        match input {
            [] => return Some(base), [b'i'] => { base.incremental = true; return Some(base); }
            [b'u', b'=', d @ b'0'..=b'7'] => { base.urgency = d - b'0'; return Some(base); }
            [b'u', b'=', d @ b'0'..=b'7', b',', b' ', b'i'] | [b'u', b'=', d @ b'0'..=b'7', b',', b'i'] | [b'i', b',', b' ', b'u', b'=', d @ b'0'..=b'7'] | [b'i', b',', b'u', b'=', d @ b'0'..=b'7'] => { (base.urgency, base.incremental) = (d - b'0', true); return Some(base); }
            [b'i', b'=', b'?', b @ (b'0' | b'1')] => { base.incremental = *b == b'1'; return Some(base); }
            [b'u', b'=', d @ b'0'..=b'7', b',', b' ', b'i', b'=', b'?', b @ (b'0' | b'1')] => { (base.urgency, base.incremental) = (d - b'0', *b == b'1'); return Some(base); }
            _ => {}
        }
        for entry in sfv::parse_dict(input) {
            let (key, member) = entry.ok()?;
            if key == b"u" { if let sfv::ListMember::Item(sfv::Item { bare: sfv::BareItem::Integer(n), .. }) = member && (0..=7).contains(&n) { base.urgency = n as u8; } }
            else if key == b"i" && let sfv::ListMember::Item(sfv::Item { bare: sfv::BareItem::Boolean(b), .. }) = member { base.incremental = b; }
        }
        Some(base)
    }
    #[derive(Clone, Debug, Default)] struct BidiOutQueue { entries: IntMap<PendingBidiOut>, prio: UrgencyBuckets<u64>, stalled_buf: Vec<(u8, u64)>, total_bytes: usize }
    impl BidiOutQueue {
        #[inline] fn is_empty(&self) -> bool { self.entries.is_empty() } #[inline] fn len(&self) -> usize { self.entries.len() } #[inline] const fn total_bytes(&self) -> usize { self.total_bytes } #[inline] fn has_queued_fin(&self, sid: u64) -> bool { self.entries.get(sid).is_some_and(|e| e.fin) }
        #[inline] fn insert_entry(&mut self, sid: u64, entry: PendingBidiOut) { self.total_bytes = self.total_bytes.saturating_add(entry.buf.len()); if let Some(prev) = self.entries.insert(sid, entry) { self.total_bytes = self.total_bytes.saturating_sub(prev.buf.len()); } }
        #[inline] fn take_entry(&mut self, sid: u64) -> Option<PendingBidiOut> { let e = self.entries.remove(sid)?; self.total_bytes = self.total_bytes.saturating_sub(e.buf.len()); Some(e) }
        #[inline] fn remove(&mut self, sid: u64) { if let Some(e) = self.take_entry(sid) && e.in_prio_queue { self.prio.unlink_links(e.queued_urgency as usize, e.link, &mut self.entries, |m, k| m.get_mut(k).map(|e| &mut e.link)); } }
        #[inline] fn push_prio(&mut self, u: usize, sid: u64) { let old_tail = self.prio.tail_link(u); let Some(e) = self.entries.get_mut(sid) else { return }; if e.in_prio_queue { return; } (e.in_prio_queue, e.queued_urgency, e.link) = (true, u as u8, IntrusiveLink { prev: old_tail, next: None }); let _ = self.prio.link_tail(u, sid, &mut self.entries, |m, k| m.get_mut(k).map(|e| &mut e.link)); }
        #[inline] fn insert_and_enqueue(&mut self, sid: u64, entry: PendingBidiOut, urgency: u8) { self.insert_entry(sid, entry); self.push_prio(urgency.min(7) as usize, sid); }
        #[inline] fn reprioritize(&mut self, sid: u64, urgency: u8) { let u = urgency.min(7); if self.entries.get(sid).is_some_and(|e| e.in_prio_queue && e.queued_urgency != u) && let Some(e) = self.take_unlinked(sid) { self.insert_and_enqueue(sid, e, u); } }
        #[inline] fn take_unlinked(&mut self, sid: u64) -> Option<PendingBidiOut> { let mut e = self.take_entry(sid)?; if e.in_prio_queue { self.prio.unlink_links(e.queued_urgency as usize, e.link, &mut self.entries, |m, k| m.get_mut(k).map(|e| &mut e.link)); (e.in_prio_queue, e.link) = (false, IntrusiveLink::EMPTY); } Some(e) }
        #[inline] fn pop_prio(&mut self, u: usize) -> Option<(u64, PendingBidiOut)> { let sid = self.prio.head(u)?; let mut e = self.take_entry(sid)?; self.prio.unlink_links(u, e.link, &mut self.entries, |m, k| m.get_mut(k).map(|e| &mut e.link)); (e.in_prio_queue, e.link) = (false, IntrusiveLink::EMPTY); Some((sid, e)) }
        #[inline] fn requeue_stalled(&mut self) { let mut s = core::mem::take(&mut self.stalled_buf); for &(u, id) in &s { self.push_prio(u as usize, id); } s.clear(); self.stalled_buf = s; }
        #[inline] fn map_tx_err<T: QuicTransport>(transport: &T, e: T::Error) -> H3Error { if transport.is_stream_error(&e) { H3Error::StreamStopped } else { H3Error::ConnectionClosed } }
        fn flush_step<T: QuicTransport>(transport: &mut T, sid: u64, buf: &mut CursorBuf, pending_fin: &mut bool) -> Result<(usize, bool), H3Error> {
            let slice = buf.as_slice();
            if slice.is_empty() { return if !*pending_fin { Ok((0, false)) } else { match transport.send_bidi_fin(sid) { Ok(true) => { *pending_fin = false; Ok((0, true)) } Ok(false) => Ok((0, false)), Err(e) => Err(Self::map_tx_err(transport, e)) } }; }
            match transport.send_bidi_stream(sid, slice, *pending_fin) { Ok(0) => Ok((0, false)), Ok(n) => { let adv = n.min(slice.len()); if *pending_fin && adv == slice.len() { *pending_fin = false; } buf.consume(adv); Ok((adv, true)) } Err(e) => Err(Self::map_tx_err(transport, e)) }
        }
        fn flush_entry<T: QuicTransport>(transport: &mut T, sid: u64, buf: &mut CursorBuf, pending_fin: &mut bool) -> Result<usize, H3Error> { let mut total = 0usize; while !buf.is_empty() || *pending_fin { let (adv, progressed) = Self::flush_step(transport, sid, buf, pending_fin)?; total += adv; if !progressed { break; } } Ok(total) }
        fn flush_all<T: QuicTransport>(&mut self, transport: &mut T, conn: &mut H3Connection, out_state: &mut IntMap<OutStreamState>) -> Result<usize, H3Error> {
            if self.entries.is_empty() { return Ok(0); } let (mut total, mut first_err) = (0usize, None); self.stalled_buf.clear();
            while let Some(u) = self.prio.highest_urgency() {
                let Some((sid, mut entry)) = self.pop_prio(u) else { break; };
                let prio = conn.stream_priority(sid); let actual_u = prio.urgency.min(7) as usize; if actual_u != u { self.insert_and_enqueue(sid, entry, actual_u as u8); continue; }
                let had_fin = entry.fin; let step = if prio.incremental { Self::flush_step(transport, sid, &mut entry.buf, &mut entry.fin) } else { Self::flush_entry(transport, sid, &mut entry.buf, &mut entry.fin).map(|n| (n, false)) };
                let remaining = !entry.buf.is_empty() || entry.fin;
                match step {
                    Ok((n, progressed)) => { total += n; if remaining { self.insert_entry(sid, entry); if progressed { self.push_prio(u, sid); } else { self.stalled_buf.push((u as u8, sid)); } } else if had_fin { conn.clear_stream_priority(sid); } }
                    Err(e) if e.is_stream_error() => { out_state.remove(sid); conn.reset_request_stream(sid); let _ = conn.encoder_mut().apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(sid)); if first_err.is_none() { first_err = Some(e); } }
                    Err(e) => { if remaining { self.insert_entry(sid, entry); self.stalled_buf.push((u as u8, sid)); } first_err = Some(e); break; }
                }
            }
            self.requeue_stalled(); if let Some(e) = first_err { Err(e) } else { Ok(total) }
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
    ($($doc:literal => $fn_name:ident($(@role $role:ident,)? $($arg:ident: $ty:ty),+) => ($body_expr:expr, $fin_expr:expr, $is_trl:expr, $enc_m:ident, $hdr_arg:ident);)*) => {
        $(#[doc = $doc] pub fn $fn_name<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, $($arg: $ty),+) -> Result<usize, H3Error> {
            $(bail_if!(self.conn.role() != H3Role::$role, H3Error::FrameUnexpected);)?
            let (body, fin) = ($body_expr, $fin_expr); let blen = body.map_or(0, <[u8]>::len);
            self.send_headers_inner(transport, stream_id, body, (fin, $is_trl), |c, w, e| c.$enc_m(stream_id, $hdr_arg, blen, fin, w, e))
        })*
    };
}

compact_items! {
    #[doc = "Zero-dependency abstraction over a QUIC transport (e.g. `tokio-quiche`, `quiche`, or in-memory mock)."] pub trait QuicTransport {
        #[doc = "Transport-specific I/O error type."] type Error;
        #[doc = "Writes `data` to a local unidirectional QUIC stream (e.g. Control or QPACK Decoder stream)."] fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error>;
        #[doc = "Writes `data` to a local unidirectional QUIC stream, optionally setting `FIN`. Custom implementors using outbound Server Push or WebTransport `FIN` must override this method because the default fallback delegates to [`Self::send_uni_stream`] and ignores `fin`."] #[inline] fn send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], _fin: bool) -> Result<usize, Self::Error> { self.send_uni_stream(stream_id, data) }
        #[doc = "Sends an empty `FIN` on a local unidirectional QUIC stream, returning `Ok(true)` if accepted or `Ok(false)` if blocked by QUIC flow control. Custom implementors using outbound Server Push or WebTransport `FIN` should override this method alongside [`Self::send_uni_stream_fin`]."] #[inline] fn send_uni_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> { self.send_uni_stream_fin(stream_id, &[], true).map(|_| true) }
        #[doc = "Writes `data` to a bidirectional QUIC stream, optionally setting `FIN`."] fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error>;
        #[doc = "Sends an empty `FIN` on bidirectional `stream_id`, returning `Ok(true)` if accepted or `Ok(false)` if blocked by QUIC flow control."] fn send_bidi_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> { self.send_bidi_stream(stream_id, &[], true).map(|_| true) }
        #[doc = "Closes the QUIC connection with an HTTP/3 application error code and reason phrase."] fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error>;
        #[doc = "Resets a bidirectional QUIC stream with an HTTP/3 application error code (optional, no-op by default)."] fn reset_stream(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> { Ok(()) }
        #[doc = "Sends a QUIC `STOP_SENDING` frame for a peer-initiated stream (optional, no-op by default)."] fn stop_sending(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> { Ok(()) }
        #[doc = "Sends an RFC 9221 / RFC 9297 QUIC `DATAGRAM` frame payload (optional, no-op by default)."] fn send_datagram(&mut self, _data: &[u8]) -> Result<usize, Self::Error> { Ok(0) }
        #[doc = "Returns the maximum writable QUIC `DATAGRAM` payload size in bytes, if supported by the transport."] fn max_datagram_size(&self) -> Option<usize> { None }
        #[doc = "Returns `true` if `err` from a stream write is stream-scoped (e.g. `StreamStopped`) rather than connection-fatal."] #[inline] fn is_stream_error(&self, _err: &Self::Error) -> bool { false }
    }

    #[derive(Clone, Debug, Default)] struct PendingUniOut { buf: CursorBuf, fin: bool }
    #[derive(Clone, Copy, Debug, Default)] struct OutPushState { push_id: u64, out: OutStreamState }
    #[derive(Clone, Debug, Default)] struct ExtTransportState {
        pending_push_ids: IntMap<([u8; 8], u8)>, push_bufs: IntMap<CursorBuf>, pending_wt_uni: IntMap<([u8; 8], u8)>, pending_wt_bidi: IntMap<([u8; 16], u8)>,
        out_uni: IntMap<PendingUniOut>, out_uni_order: VecDeque<u64>, out_uni_bytes: usize,
        out_push_state: IntMap<OutPushState>, out_wt_uni: IntMap<u64>, out_wt_bidi: IntMap<u64>,
    }

    #[doc = "High-level driver that routes [`TransportEvent`]s from any [`QuicTransport`] into an [`H3Connection`]."]
    #[derive(Clone, Debug)] pub struct H3TransportDriver {
        conn: H3Connection, unknown_uni_streams: IntSet, pending_uni_types: IntMap<([u8; 8], u8)>,
        control_buf: CursorBuf, qpack_enc_buf: CursorBuf, qpack_dec_buf: CursorBuf,
        bidi_in: BidiInTable, bidi_out: BidiOutQueue, bidi_out_state: IntMap<OutStreamState>, finished_out_order: VecDeque<u64>, active_out_order: VecDeque<u64>,
        pending_control_out: CursorBuf, pending_encoder_out: CursorBuf, pending_decoder_out: CursorBuf,
        unblocked_buf: Vec<u64>, tx_wire_buf: Vec<u8>, tx_enc_buf: Vec<u8>,
        local_control_stream_id: Option<u64>, local_qpack_encoder_stream_id: Option<u64>, local_qpack_encoder_opened: bool,
        local_qpack_decoder_stream_id: Option<u64>, local_qpack_decoder_opened: bool, ext: Option<Box<ExtTransportState>>,
    }

    impl H3TransportDriver {
        #[doc = "Wraps an [`H3Connection`] in a transport driver."] pub fn new(conn: H3Connection) -> Self { Self { conn, unknown_uni_streams: IntSet::new(), pending_uni_types: IntMap::new(), control_buf: CursorBuf::default(), qpack_enc_buf: CursorBuf::default(), qpack_dec_buf: CursorBuf::default(), bidi_in: BidiInTable::default(), bidi_out: BidiOutQueue::default(), bidi_out_state: IntMap::new(), finished_out_order: VecDeque::new(), active_out_order: VecDeque::new(), pending_control_out: CursorBuf::default(), pending_encoder_out: CursorBuf::default(), pending_decoder_out: CursorBuf::default(), unblocked_buf: Vec::new(), tx_wire_buf: Vec::new(), tx_enc_buf: Vec::new(), local_control_stream_id: None, local_qpack_encoder_stream_id: None, local_qpack_encoder_opened: false, local_qpack_decoder_stream_id: None, local_qpack_decoder_opened: false, ext: None } }
        pub_getters! {
            "Returns a shared reference to the underlying [`H3Connection`]." => pub const fn connection(&self) -> &H3Connection { &self.conn };
            "Returns the configured local Control stream ID, if set." => pub const fn local_control_stream_id(&self) -> Option<u64> { self.local_control_stream_id };
            "Returns the configured local QPACK encoder stream ID, if set." => pub const fn local_qpack_encoder_stream_id(&self) -> Option<u64> { self.local_qpack_encoder_stream_id };
            "Returns the configured local QPACK decoder stream ID, if set." => pub const fn local_qpack_decoder_stream_id(&self) -> Option<u64> { self.local_qpack_decoder_stream_id };
        }
        pub_getters! {
            "Returns the aggregate bytes currently buffered across all inbound and outbound bidirectional streams and queued outbound push / WebTransport unidirectional streams." => pub fn buffered_stream_bytes(&self) -> usize { self.bidi_in.total_bytes().saturating_add(self.bidi_out.total_bytes()).saturating_add(self.ext.as_deref().map_or(0, |e| e.out_uni_bytes)) };
            "Returns the number of currently tracked non-critical/pending unidirectional streams." => pub fn tracked_uni_stream_count(&self) -> usize { self.unknown_uni_streams.len() + self.pending_uni_types.len() + self.ext.as_deref().map_or(0, |e| e.pending_push_ids.len() + e.push_bufs.len() + e.pending_wt_uni.len()) };
            "Returns `true` if any outbound control, QPACK, bidirectional, push, or WebTransport stream bytes are queued awaiting QUIC flow control." => pub fn has_pending_writes(&self) -> bool { !self.pending_control_out.is_empty() || !self.pending_encoder_out.is_empty() || !self.tx_enc_buf.is_empty() || !self.pending_decoder_out.is_empty() || (self.local_qpack_decoder_stream_id.is_some() && self.conn.has_decoder_stream_bytes()) || !self.bidi_out.is_empty() || self.ext.as_deref().is_some_and(|e| !e.out_uni.is_empty()) };
            "Internal frame buffer limit." => fn max_frame_buf(&self) -> usize { self.conn.config().max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD) };
            "Internal aggregate bidirectional stream buffer limit." => fn max_total_stream_buf(&self) -> usize { self.conn.config().max_total_buffered_bytes };
            "Internal QPACK encoder buffer limit." => fn max_qpack_buf(&self) -> usize { self.conn.config().qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD) };
            "Internal known uni stream lookup." => fn known_uni_type(&self, sid: u64) -> Option<UniStreamType> { let s = Some(sid); if self.conn.control_stream_id() == s { Some(UniStreamType::Control) } else if self.conn.qpack_encoder_stream_id() == s { Some(UniStreamType::QpackEncoder) } else if self.conn.qpack_decoder_stream_id() == s { Some(UniStreamType::QpackDecoder) } else if self.conn.push_stream_id(sid).is_some() || self.ext.as_deref().is_some_and(|e| e.pending_push_ids.contains_key(sid)) { Some(UniStreamType::Push) } else if self.conn.webtransport_uni_session(sid).is_some() || self.ext.as_deref().is_some_and(|e| e.pending_wt_uni.contains_key(sid)) { Some(UniStreamType::WebTransport) } else if self.unknown_uni_streams.contains(sid) { Some(UniStreamType::Unknown(0)) } else { None } };
        }
        pub_getters! {
            "Sets the local Control unidirectional stream ID used to send `SETTINGS`, `GOAWAY`, and `PRIORITY_UPDATE`." => pub fn set_local_control_stream(&mut self, stream_id: u64) { self.local_control_stream_id = Some(stream_id); };
            "Sets the local QPACK encoder unidirectional stream ID used to flush dynamic table instructions." => pub fn set_local_qpack_encoder_stream(&mut self, stream_id: u64) { if self.local_qpack_encoder_stream_id != Some(stream_id) { self.local_qpack_encoder_stream_id = Some(stream_id); self.local_qpack_encoder_opened = false; self.pending_encoder_out.clear(); self.tx_enc_buf.clear(); } };
            "Sets the local QPACK decoder unidirectional stream ID used to flush `SectionAck` / `StreamCancellation`." => pub fn set_local_qpack_decoder_stream(&mut self, stream_id: u64) { if self.local_qpack_decoder_stream_id != Some(stream_id) { self.local_qpack_decoder_stream_id = Some(stream_id); self.local_qpack_decoder_opened = false; self.pending_decoder_out.clear(); } };
            "Returns a mutable reference to the underlying [`H3Connection`]." => pub fn connection_mut(&mut self) -> &mut H3Connection { &mut self.conn };
            "Sets or overrides the RFC 9218 [`H3Priority`] for `stream_id` and reprioritizes any queued outbound bytes in O(1)." => pub fn set_stream_priority(&mut self, stream_id: u64, priority: H3Priority) { self.conn.set_stream_priority(stream_id, priority); self.bidi_out.reprioritize(stream_id, priority.urgency); };
            "Releases buffered bytes and connection state for a reset bidirectional request stream." => pub fn reset_bidi_stream(&mut self, stream_id: u64) { self.bidi_in.remove(stream_id); self.bidi_out.remove(stream_id); self.bidi_out_state.remove(stream_id); if let Some(e) = self.ext.as_deref_mut() { e.pending_wt_bidi.remove(stream_id); e.out_wt_bidi.remove(stream_id); } self.conn.reset_request_stream(stream_id); };
        }

        #[cold] #[inline(never)] fn ext_mut(&mut self) -> &mut ExtTransportState { self.ext.get_or_insert_with(|| Box::new(ExtTransportState::default())) }
        #[inline] fn release_uni_stream(&mut self, sid: u64) { self.unknown_uni_streams.remove(sid); self.pending_uni_types.remove(sid); if let Some(e) = self.ext.as_deref_mut() { e.pending_push_ids.remove(sid); e.push_bufs.remove(sid); e.pending_wt_uni.remove(sid); } self.conn.release_uni_stream_state(sid); }
        #[inline] fn check_stream_buf_cap(&self, cur: usize, add: usize) -> Result<(), H3Error> { bail_if!(self.buffered_stream_bytes().saturating_add(cur).saturating_add(add) > self.max_total_stream_buf(), H3Error::FrameTooLarge); Ok(()) }
        fn flush_uni_queue<T: QuicTransport>(transport: &mut T, sid: u64, queue: &mut CursorBuf) -> Result<usize, H3Error> { let mut total = 0usize; while !queue.is_empty() { match transport.send_uni_stream(sid, queue.as_slice()) { Ok(0) => break, Ok(n) => { let a = n.min(queue.len()); queue.consume(a); total += a; } Err(_) => return Err(H3Error::ConnectionClosed) } } Ok(total) }
        fn send_or_queue_uni<T: QuicTransport>(transport: &mut T, sid: u64, queue: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<usize, H3Error> {
            let mut total = Self::flush_uni_queue(transport, sid, queue)?; if !queue.is_empty() { queue.append(data, max_buf)?; return Ok(total); }
            let mut sent = 0usize; while sent < data.len() { match transport.send_uni_stream(sid, &data[sent..]) { Ok(0) => { queue.append(&data[sent..], max_buf)?; break; } Ok(n) => { let a = n.min(data.len() - sent); sent += a; total += a; } Err(_) => return Err(H3Error::ConnectionClosed) } } Ok(total)
        }
        #[inline] fn on_bidi_stream_stopped(&mut self, sid: u64) { self.bidi_out_state.remove(sid); self.conn.reset_request_stream(sid); let _ = self.conn.encoder_mut().apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(sid)); }
        #[cfg(feature = "tokio-quiche")] fn clear_on_close(&mut self) { self.unknown_uni_streams.clear(); self.pending_uni_types.clear(); self.control_buf.clear(); self.qpack_enc_buf.clear(); self.qpack_dec_buf.clear(); self.bidi_in = BidiInTable::default(); self.bidi_out = BidiOutQueue::default(); self.bidi_out_state.clear(); self.finished_out_order.clear(); self.active_out_order.clear(); self.pending_control_out.clear(); self.pending_encoder_out.clear(); self.pending_decoder_out.clear(); self.tx_enc_buf.clear(); self.ext = None; }
        #[inline] fn record_out_state(&mut self, sid: u64, st: OutStreamState) {
            let (prev, cap) = (self.bidi_out_state.insert(sid, st), self.conn.metadata_cap());
            if st.phase == OUT_PHASE_FINISHED { self.finished_out_order.push_back(sid); } else if prev.is_none() { self.active_out_order.push_back(sid); }
            while self.finished_out_order.len() > cap || (self.bidi_out_state.len() > cap && !self.finished_out_order.is_empty()) { if let Some(old) = self.finished_out_order.pop_front() && old != sid && self.bidi_out_state.get(old).is_some_and(|s| s.phase == OUT_PHASE_FINISHED) { self.bidi_out_state.remove(old); } }
            while self.bidi_out_state.len() > cap || self.active_out_order.len() > cap.saturating_mul(2) { let Some(old) = self.active_out_order.pop_front() else { break; }; if old != sid && self.bidi_out_state.get(old).is_some_and(|s| s.phase != OUT_PHASE_FINISHED) && self.bidi_out_state.len() > cap { self.bidi_out_state.remove(old); } }
        }
        #[inline] fn data_frames_wire_len(body_len: usize, max_payload: usize) -> Result<usize, H3Error> { if body_len == 0 { return Ok(0); } bail_if!(max_payload == 0, H3Error::FrameTooLarge); let (full, rem) = (body_len / max_payload, body_len % max_payload); let mut total = if full > 0 { full.checked_mul(1usize.saturating_add(varint_len(max_payload as u64).ok_or(H3Error::FrameTooLarge)?).saturating_add(max_payload)).ok_or(H3Error::FrameTooLarge)? } else { 0 }; if rem > 0 { total = total.checked_add(1usize.saturating_add(varint_len(rem as u64).ok_or(H3Error::FrameTooLarge)?).saturating_add(rem)).ok_or(H3Error::FrameTooLarge)?; } Ok(total) }
        fn send_or_queue_bidi_parts<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, head: &[u8], tail: &[u8], fin: bool, error_on_zero_fresh: bool) -> Result<usize, H3Error> {
            let (max_q, urgency, total_len, mut prior_flushed) = (self.max_total_stream_buf(), self.conn.stream_priority(sid).urgency, head.len().saturating_add(tail.len()), 0usize);
            if let Some(mut entry) = self.bidi_out.take_unlinked(sid) {
                if entry.fin { self.bidi_out.insert_and_enqueue(sid, entry, urgency); return Err(H3Error::FrameUnexpected); }
                let total = match BidiOutQueue::flush_entry(transport, sid, &mut entry.buf, &mut entry.fin) { Ok(n) => n, Err(e) => { if e.is_stream_error() { self.on_bidi_stream_stopped(sid); } else { self.bidi_out.insert_and_enqueue(sid, entry, urgency); } return Err(e); } };
                if !entry.buf.is_empty() || entry.fin {
                    if let Err(e) = self.check_stream_buf_cap(entry.buf.len(), total_len).and_then(|()| { if !head.is_empty() { entry.buf.append(head, max_q)?; }
                        if !tail.is_empty() { entry.buf.append(tail, max_q)?; } Ok(()) }) { self.bidi_out.insert_and_enqueue(sid, entry, urgency); return Err(e); }
                    entry.fin |= fin; let n = match BidiOutQueue::flush_entry(transport, sid, &mut entry.buf, &mut entry.fin) { Ok(n) => n, Err(e) => { if e.is_stream_error() { self.on_bidi_stream_stopped(sid); } else if !entry.buf.is_empty() || entry.fin { self.bidi_out.insert_and_enqueue(sid, entry, urgency); } return Err(e); } };
                    if !entry.buf.is_empty() || entry.fin { self.bidi_out.insert_and_enqueue(sid, entry, urgency); } else if fin { self.conn.clear_stream_priority(sid); } return Ok(total + n);
                }
                prior_flushed = total;
            }
            if total_len == 0 { if !fin { return Ok(prior_flushed); } return match transport.send_bidi_fin(sid) { Ok(true) => { self.conn.clear_stream_priority(sid); Ok(prior_flushed) } Ok(false) => { bail_if!(self.bidi_out.len() >= self.conn.metadata_cap(), H3Error::MaxConcurrentStreamsExceeded); self.bidi_out.insert_and_enqueue(sid, PendingBidiOut { fin: true, ..PendingBidiOut::default() }, urgency); Ok(prior_flushed) } Err(e) => { let err = BidiOutQueue::map_tx_err(transport, e); if err.is_stream_error() { self.on_bidi_stream_stopped(sid); } Err(err) } }; }
            bail_if!(self.bidi_out.len() >= self.conn.metadata_cap(), H3Error::MaxConcurrentStreamsExceeded); self.check_stream_buf_cap(0, total_len)?; let mut sent = 0usize;
            for (i, &(part, part_fin)) in [(head, fin && tail.is_empty()), (tail, fin)].iter().enumerate() {
                let mut off = 0usize;
                while off < part.len() { match transport.send_bidi_stream(sid, &part[off..], part_fin) { Ok(0) => { bail_if!(sent == 0 && prior_flushed == 0 && error_on_zero_fresh, H3Error::BufferTooSmall); let mut q = CursorBuf::default(); q.append(&part[off..], max_q)?; if i == 0 && !tail.is_empty() { q.append(tail, max_q)?; } self.bidi_out.insert_and_enqueue(sid, PendingBidiOut { buf: q, fin, ..PendingBidiOut::default() }, urgency); return Ok(prior_flushed + sent); } Ok(n) => { let a = n.min(part.len() - off); off += a; sent += a; } Err(e) => { let err = BidiOutQueue::map_tx_err(transport, e); if err.is_stream_error() { self.on_bidi_stream_stopped(sid); } return Err(err); } } }
            }
            if fin { self.conn.clear_stream_priority(sid); } Ok(prior_flushed + sent)
        }
        #[doc = "Flushes all outbound bytes queued under QUIC flow-control backpressure across Control, QPACK, bidirectional, push, and WebTransport streams."] pub fn flush_pending<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            let mut total = 0usize; if let Some(id) = self.local_control_stream_id { total += Self::flush_uni_queue(transport, id, &mut self.pending_control_out)?; } self.queue_tx_enc_buf(); if let Some(id) = self.local_qpack_encoder_stream_id { total += Self::flush_uni_queue(transport, id, &mut self.pending_encoder_out)?; }
            if self.local_qpack_decoder_stream_id.is_some() { total += self.flush_decoder_out_inner(transport)?; }
            total += self.bidi_out.flush_all(transport, &mut self.conn, &mut self.bidi_out_state)?;
            if self.ext.as_deref().is_some_and(|e| !e.out_uni.is_empty()) { total += self.flush_ext_uni_out_cold(transport)?; }
            Ok(total)
        }
        #[cold] #[inline(never)] fn finish_ext_uni_stream(&mut self, sid: u64) {
            if let Some(ext) = self.ext.as_deref_mut() {
                ext.out_wt_uni.remove(sid);
                if let Some(pst) = ext.out_push_state.get(sid).copied() && pst.out.phase == OUT_PHASE_FINISHED { ext.out_push_state.remove(sid); self.conn.clear_push_priority(pst.push_id); }
            }
        }
        #[cold] #[inline(never)] fn drop_ext_uni_stream(&mut self, sid: u64) {
            if let Some(ext) = self.ext.as_deref_mut() { ext.out_wt_uni.remove(sid); if let Some(pst) = ext.out_push_state.remove(sid) { self.conn.clear_push_priority(pst.push_id); } }
        }
        #[cold] #[inline(never)] fn flush_ext_uni_entry<T: QuicTransport>(transport: &mut T, sid: u64, buf: &mut CursorBuf, pending_fin: &mut bool) -> Result<usize, H3Error> {
            let mut total = 0usize;
            while !buf.is_empty() || *pending_fin {
                let slice = buf.as_slice();
                if slice.is_empty() {
                    match transport.send_uni_fin(sid) { Ok(true) => { *pending_fin = false; } Ok(false) => break, Err(e) => return Err(BidiOutQueue::map_tx_err(transport, e)) }
                } else {
                    match transport.send_uni_stream_fin(sid, slice, *pending_fin) { Ok(0) => break, Ok(n) => { let a = n.min(slice.len()); if *pending_fin && a == slice.len() { *pending_fin = false; } buf.consume(a); total += a; } Err(e) => return Err(BidiOutQueue::map_tx_err(transport, e)) }
                }
            }
            Ok(total)
        }
        #[cold] #[inline(never)] fn flush_ext_uni_out_cold<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            let (mut total, mut first_err) = (0usize, None);
            let mut order = core::mem::take(&mut self.ext_mut().out_uni_order);
            let mut next_order = VecDeque::new();
            while let Some(sid) = order.pop_front() {
                let Some(mut entry) = self.ext_mut().out_uni.remove(sid) else { continue };
                self.ext_mut().out_uni_bytes = self.ext_mut().out_uni_bytes.saturating_sub(entry.buf.len());
                let had_fin = entry.fin;
                match Self::flush_ext_uni_entry(transport, sid, &mut entry.buf, &mut entry.fin) {
                    Ok(n) => { total += n; if !entry.buf.is_empty() || entry.fin { let ext = self.ext_mut(); ext.out_uni_bytes = ext.out_uni_bytes.saturating_add(entry.buf.len()); ext.out_uni.insert(sid, entry); next_order.push_back(sid); } else if had_fin { self.finish_ext_uni_stream(sid); } }
                    Err(e) if e.is_stream_error() => { self.drop_ext_uni_stream(sid); if first_err.is_none() { first_err = Some(e); } }
                    Err(e) => { if !entry.buf.is_empty() || entry.fin { let ext = self.ext_mut(); ext.out_uni_bytes = ext.out_uni_bytes.saturating_add(entry.buf.len()); ext.out_uni.insert(sid, entry); next_order.push_back(sid); } while let Some(rem) = order.pop_front() { next_order.push_back(rem); } first_err = Some(e); break; }
                }
            }
            self.ext_mut().out_uni_order = next_order;
            if let Some(e) = first_err { Err(e) } else { Ok(total) }
        }
        #[cold] #[inline(never)] fn send_or_queue_ext_uni<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, head: &[u8], tail: &[u8], fin: bool) -> Result<usize, H3Error> {
            let (max_q, total_len, mut prior_flushed) = (self.max_total_stream_buf(), head.len().saturating_add(tail.len()), 0usize);
            if let Some(mut entry) = self.ext.as_deref_mut().and_then(|e| e.out_uni.remove(sid)) {
                self.ext_mut().out_uni_bytes = self.ext_mut().out_uni_bytes.saturating_sub(entry.buf.len());
                if entry.fin { let ext = self.ext_mut(); ext.out_uni_bytes = ext.out_uni_bytes.saturating_add(entry.buf.len()); ext.out_uni.insert(sid, entry); return Err(H3Error::FrameUnexpected); }
                let total = match Self::flush_ext_uni_entry(transport, sid, &mut entry.buf, &mut entry.fin) { Ok(n) => n, Err(e) => { if e.is_stream_error() { self.drop_ext_uni_stream(sid); } else { let ext = self.ext_mut(); ext.out_uni_bytes = ext.out_uni_bytes.saturating_add(entry.buf.len()); ext.out_uni.insert(sid, entry); } return Err(e); } };
                if !entry.buf.is_empty() || entry.fin {
                    if let Err(e) = self.check_stream_buf_cap(entry.buf.len(), total_len).and_then(|()| {
                        if !head.is_empty() { entry.buf.append(head, max_q)?; }
                        if !tail.is_empty() { entry.buf.append(tail, max_q)?; }
                        Ok(())
                    }) { let ext = self.ext_mut(); ext.out_uni_bytes = ext.out_uni_bytes.saturating_add(entry.buf.len()); ext.out_uni.insert(sid, entry); return Err(e); }
                    entry.fin |= fin;
                    let n = match Self::flush_ext_uni_entry(transport, sid, &mut entry.buf, &mut entry.fin) { Ok(n) => n, Err(e) => { if e.is_stream_error() { self.drop_ext_uni_stream(sid); } else if !entry.buf.is_empty() || entry.fin { let ext = self.ext_mut(); ext.out_uni_bytes = ext.out_uni_bytes.saturating_add(entry.buf.len()); ext.out_uni.insert(sid, entry); } return Err(e); } };
                    if !entry.buf.is_empty() || entry.fin { let ext = self.ext_mut(); ext.out_uni_bytes = ext.out_uni_bytes.saturating_add(entry.buf.len()); ext.out_uni.insert(sid, entry); }
                    return Ok(total + n);
                }
                prior_flushed = total;
            }
            if total_len == 0 {
                if !fin { return Ok(prior_flushed); }
                return match transport.send_uni_fin(sid) {
                    Ok(true) => Ok(prior_flushed),
                    Ok(false) => { let ext = self.ext_mut(); ext.out_uni.insert(sid, PendingUniOut { buf: CursorBuf::default(), fin: true }); ext.out_uni_order.push_back(sid); Ok(prior_flushed) }
                    Err(e) => { let err = BidiOutQueue::map_tx_err(transport, e); if err.is_stream_error() { self.drop_ext_uni_stream(sid); } Err(err) }
                };
            }
            self.check_stream_buf_cap(0, total_len)?;
            let mut sent = 0usize;
            for (i, &(part, part_fin)) in [(head, fin && tail.is_empty()), (tail, fin)].iter().enumerate() {
                let mut off = 0usize;
                while off < part.len() {
                    match transport.send_uni_stream_fin(sid, &part[off..], part_fin) {
                        Ok(0) => { let mut q = CursorBuf::default(); q.append(&part[off..], max_q)?; if i == 0 && !tail.is_empty() { q.append(tail, max_q)?; } let ext = self.ext_mut(); ext.out_uni_bytes = ext.out_uni_bytes.saturating_add(q.len()); ext.out_uni.insert(sid, PendingUniOut { buf: q, fin }); ext.out_uni_order.push_back(sid); return Ok(prior_flushed + sent); }
                        Ok(n) => { let a = n.min(part.len() - off); off += a; sent += a; }
                        Err(e) => { let err = BidiOutQueue::map_tx_err(transport, e); if err.is_stream_error() { self.drop_ext_uni_stream(sid); } return Err(err); }
                    }
                }
            }
            Ok(prior_flushed + sent)
        }
        #[inline] fn flush_decoder_out_inner<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
            let Some(id) = self.local_qpack_decoder_stream_id else { return Ok(0) }; let mut total = Self::flush_uni_queue(transport, id, &mut self.pending_decoder_out)?; if !self.conn.has_decoder_stream_bytes() { return Ok(total); }
            let max_out = self.conn.max_decoder_buf(); if !self.local_qpack_decoder_opened { let mut hdr = [0u8; 8]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr); let _ = UniStreamType::QpackDecoder.encode(&mut sink); self.pending_decoder_out.append(sink.as_slice(), max_out)?; self.local_qpack_decoder_opened = true; }
            if self.pending_decoder_out.is_empty() { let (mut off, len) = (0usize, self.conn.decoder_stream_out_slice().len()); while off < len { match transport.send_uni_stream(id, &self.conn.decoder_stream_out_slice()[off..]) { Ok(0) => break, Ok(n) => { let a = n.min(len - off); off += a; total += a; } Err(_) => { self.conn.consume_decoder_stream_bytes(off); return Err(H3Error::ConnectionClosed); } } } if off < len { self.pending_decoder_out.append(&self.conn.decoder_stream_out_slice()[off..], max_out)?; } self.conn.consume_decoder_stream_bytes(len); }
            else { self.pending_decoder_out.append(self.conn.decoder_stream_out_slice(), max_out)?; self.conn.consume_decoder_stream_bytes(usize::MAX); total += Self::flush_uni_queue(transport, id, &mut self.pending_decoder_out)?; } Ok(total)
        }
        fn flush_decoder_out<T: QuicTransport>(&mut self, transport: &mut T) -> Result<(), H3Error> { self.flush_decoder_out_inner(transport).map(|_| ()) }
        fn drain_buffered<F: FnMut(&[u8]) -> (usize, Option<H3Error>)>(buf: &mut CursorBuf, data: &[u8], max_buf: usize, mut drain: F) -> Result<(), H3Error> { if buf.is_empty() { let (pos, err) = drain(data); if err.is_none() && pos < data.len() { buf.append(&data[pos..], max_buf)?; } return err.map_or(Ok(()), Err); } buf.append(data, max_buf)?; let (pos, err) = drain(buf.as_slice()); if pos > 0 { buf.consume(pos); } err.map_or(Ok(()), Err) }
        fn feed_control_chunk<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, data: &[u8], on_event: &mut F) -> Result<(), H3Error> { let (max_buf, mut buf) = (self.max_frame_buf(), core::mem::take(&mut self.control_buf)); let res = Self::drain_buffered(&mut buf, data, max_buf, |slice| { let mut pos = 0; while pos < slice.len() { match self.conn.feed_control_frame(&slice[pos..]) { Ok((ev, n)) => { if let H3Event::PriorityUpdate { is_push: false, element_id, .. } = ev { self.bidi_out.reprioritize(element_id, self.conn.stream_priority(element_id).urgency); } on_event(ev, &self.conn); pos += n; } Err(H3Error::Incomplete) => return (pos, None), Err(e) => return (pos, Some(e)) } } (pos, None) }); self.control_buf = buf; res }
        fn feed_qpack_stream(is_encoder: bool, conn: &mut H3Connection, buf: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<(), H3Error> { Self::drain_buffered(buf, data, max_buf, |s| match if is_encoder { conn.feed_qpack_encoder_stream(s) } else { conn.feed_qpack_decoder_stream(s) } { Ok(n) => (n, None), Err(e) => (0, Some(e)) }) }
        fn check_uni_limit<T: QuicTransport>(&self, transport: &mut T, sid: u64, is_new: bool) -> Result<(), H3Error> { if is_new && self.tracked_uni_stream_count() >= self.conn.config().max_uni_streams { let _ = transport.stop_sending(sid, H3ErrorCode::NoError); return Err(H3Error::MaxConcurrentStreamsExceeded); } Ok(()) }
        fn handle_uni_data<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, sid: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            self.conn.ensure_app_data()?;
            let (ty, pos) = if let Some(ty) = self.known_uni_type(sid) { (ty, 0) } else {
                let pending = self.pending_uni_types.remove(sid); if pending.is_none() && data.is_empty() { return Ok(()); }
                let (hdr, prev_len, total) = accum_prefix(pending.unwrap_or(([0u8; 8], 0)), data);
                match self.conn.open_uni_stream(sid, &hdr[..total]) {
                    Ok((ty, consumed)) => { if !ty.is_critical() { if !fin || matches!(ty, UniStreamType::Push | UniStreamType::WebTransport) { self.check_uni_limit(transport, sid, pending.is_none())?; } match ty { UniStreamType::Push => { self.ext_mut().pending_push_ids.insert(sid, ([0u8; 8], 0)); } UniStreamType::WebTransport => { self.ext_mut().pending_wt_uni.insert(sid, ([0u8; 8], 0)); } _ if !fin => { self.unknown_uni_streams.insert(sid); } _ => {} } } (ty, consumed.saturating_sub(prev_len)) }
                    Err(H3Error::Incomplete) if !fin => { self.check_uni_limit(transport, sid, pending.is_none())?; self.pending_uni_types.insert(sid, (hdr, total as u8)); return Ok(()); }
                    Err(H3Error::Incomplete) => return Err(H3Error::FrameError),
                    Err(e) => { if e == H3Error::StreamCreationError { let _ = transport.stop_sending(sid, H3ErrorCode::StreamCreationError); } return Err(e); }
                }
            };
            let rem = &data[pos..];
            match ty {
                UniStreamType::Control if !rem.is_empty() => self.feed_control_chunk(rem, on_event)?,
                UniStreamType::QpackEncoder if !rem.is_empty() => {
                    let max_buf = self.max_qpack_buf(); Self::feed_qpack_stream(true, &mut self.conn, &mut self.qpack_enc_buf, rem, max_buf)?;
                    let mut unblocked_ids = core::mem::take(&mut self.unblocked_buf); unblocked_ids.clear();
                    while let Some((bsid, res)) = self.conn.poll_unblocked_with_stream() { match res { Ok(ev) => { on_event(ev, &self.conn); if self.bidi_in.contains(bsid) { unblocked_ids.push(bsid); } } Err(e) if e.is_stream_error() => self.isolate_bidi_stream_error(transport, bsid, e), Err(e) => { self.unblocked_buf = unblocked_ids; return Err(e); } } }
                    for &bsid in &unblocked_ids { if let Some(st) = self.bidi_in.remove(bsid) { let pfin = st.pending_fin; if let Err(e) = self.drain_bidi_state(bsid, st, &[], pfin, on_event) { if e.is_stream_error() { self.isolate_bidi_stream_error(transport, bsid, e); } else { self.unblocked_buf = unblocked_ids; return Err(e); } } } }
                    self.unblocked_buf = unblocked_ids; self.conn.emit_qpack_insert_count_increment();
                }
                UniStreamType::QpackDecoder if !rem.is_empty() => Self::feed_qpack_stream(false, &mut self.conn, &mut self.qpack_dec_buf, rem, MAX_QPACK_DECODER_BUF)?,
                UniStreamType::Push => self.feed_push_uni_data(sid, rem, fin, on_event)?, UniStreamType::WebTransport => self.feed_wt_uni_data(sid, rem, fin, on_event)?, _ => {}
            }
            if fin { self.conn.close_uni_stream(sid)?; self.release_uni_stream(sid); } Ok(())
        }
        #[cold] #[inline(never)] fn feed_push_uni_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, sid: u64, mut rem: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            if let Some(prev) = self.ext.as_deref_mut().and_then(|e| e.pending_push_ids.remove(sid)) {
                let (hdr, prev_len, total) = accum_prefix(prev, rem);
                match self.conn.bind_push_stream(sid, &hdr[..total]) { Ok((_, consumed)) => rem = &rem[consumed.saturating_sub(prev_len)..], Err(H3Error::Incomplete) if !fin => { self.ext_mut().pending_push_ids.insert(sid, (hdr, total as u8)); return Ok(()); } Err(H3Error::Incomplete) => return Err(H3Error::FrameError), Err(e) => return Err(e) }
            }
            let (max_buf, mut buf) = (self.max_frame_buf(), self.ext.as_deref_mut().and_then(|e| e.push_bufs.remove(sid)).unwrap_or_default());
            Self::drain_buffered(&mut buf, rem, max_buf, |slice| { let mut pos = 0; while pos < slice.len() { match self.conn.feed_push_frame(sid, &slice[pos..], fin) { Ok((ev, n)) => { on_event(ev, &self.conn); pos += n; } Err(H3Error::Incomplete) => return (pos, None), Err(e) => return (pos, Some(e)) } } (pos, None) })?;
            if fin { bail_if!(!buf.is_empty(), H3Error::FrameError); self.conn.finish_push_stream(sid)?; } else if !buf.is_empty() { self.ext_mut().push_bufs.insert(sid, buf); } Ok(())
        }
        #[cold] #[inline(never)] fn feed_wt_uni_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, sid: u64, mut rem: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            let session_id = if let Some(prev) = self.ext.as_deref_mut().and_then(|e| e.pending_wt_uni.remove(sid)) {
                let (hdr, prev_len, total) = accum_prefix(prev, rem);
                match self.conn.bind_webtransport_uni_stream(sid, &hdr[..total]) { Ok((sess, consumed)) => { rem = &rem[consumed.saturating_sub(prev_len)..]; sess } Err(H3Error::Incomplete) if !fin => { self.ext_mut().pending_wt_uni.insert(sid, (hdr, total as u8)); return Ok(()); } Err(H3Error::Incomplete) => return Err(H3Error::FrameError), Err(e) => return Err(e) }
            } else { self.conn.webtransport_uni_session(sid).ok_or(H3Error::IdError)? };
            if !rem.is_empty() || fin { on_event(H3Event::WebTransportUniData { stream_id: sid, session_id, data: rem, fin }, &self.conn); } Ok(())
        }
        #[cold] #[inline(never)] fn handle_wt_bidi_open_cold<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, sid: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<bool, H3Error> {
            let (hdr, prev_len, total) = accum_prefix(self.ext.as_deref_mut().and_then(|e| e.pending_wt_bidi.remove(sid)).unwrap_or(([0u8; 16], 0)), data);
            if total >= 2 && (hdr[0] != 0x40 || hdr[1] != 0x41) { bail_if!((sid & 0x03) == 0x01, H3Error::FrameUnexpected); return Ok(false); }
            match self.conn.feed_webtransport_bidi_header(sid, &hdr[..total]) { Ok((session_id, consumed)) => { let rem = &data[consumed.saturating_sub(prev_len)..]; if !rem.is_empty() || fin { on_event(H3Event::WebTransportBidiData { stream_id: sid, session_id, data: rem, fin }, &self.conn); } let _ = fin.then(|| self.conn.reset_request_stream(sid)); Ok(true) } Err(H3Error::Incomplete) if !fin => { bail_if!(self.ext.as_deref().is_some_and(|e| e.pending_wt_bidi.len() >= self.conn.metadata_cap()), H3Error::MaxConcurrentStreamsExceeded); self.ext_mut().pending_wt_bidi.insert(sid, (hdr, total as u8)); Ok(true) } Err(H3Error::Incomplete) => Err(H3Error::FrameError), Err(e) => Err(e) }
        }
        fn drain_bidi_slice<F: FnMut(H3Event<'_>, &H3Connection)>(conn: &mut H3Connection, sid: u64, slice: &[u8], fin: bool, remaining_data: &mut u64, on_event: &mut F) -> Result<(usize, bool), H3Error> {
            let (max_payload, mut pos) = (conn.config().max_frame_payload_size as u64, 0usize);
            while pos < slice.len() {
                if *remaining_data > 0 { let take = ((slice.len() - pos) as u64).min(*remaining_data) as usize; *remaining_data -= take as u64; on_event(conn.feed_request_data_chunk(sid, &slice[pos..pos + take], fin && (pos + take == slice.len()) && *remaining_data == 0)?, conn); pos += take; continue; }
                let (hdr, hdr_len) = match H3FrameHeader::decode(&slice[pos..]) { Ok(v) => v, Err(H3Error::Incomplete) => return Ok((pos, false)), Err(e) => return Err(e) };
                if hdr.frame_type == H3FrameType::Data { bail_if!(hdr.length > max_payload, H3Error::FrameTooLarge); pos += hdr_len; if hdr.length == 0 { on_event(conn.feed_request_data_chunk(sid, &[], fin && pos == slice.len())?, conn); } else { *remaining_data = hdr.length; } continue; }
                bail_if!(!matches!(hdr.frame_type, H3FrameType::Headers | H3FrameType::Unknown(_)) && !(hdr.frame_type == H3FrameType::PushPromise && conn.role() == H3Role::Client), H3Error::FrameUnexpected);
                let payload_len = usize::try_from(hdr.length).map_err(|_| H3Error::FrameTooLarge)?; bail_if!(payload_len as u64 > max_payload, H3Error::FrameTooLarge);
                let total = hdr_len.checked_add(payload_len).ok_or(H3Error::FrameTooLarge)?; if slice.len() - pos < total { return Ok((pos, false)); }
                let ev = conn.feed_request_frame_parsed(sid, hdr.frame_type, &slice[pos + hdr_len..pos + total], fin && pos + total == slice.len())?;
                let blocked = matches!(ev, H3Event::HeadersBlocked { .. }); on_event(ev, conn); pos += total; if blocked { return Ok((pos, true)); }
            }
            Ok((pos, false))
        }
        fn drain_bidi_state<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, sid: u64, mut st: BidiStreamState, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            let max_buf = self.max_frame_buf();
            if self.conn.is_stream_blocked(sid) { if !data.is_empty() { self.check_stream_buf_cap(st.buf.len(), data.len()).and_then(|()| st.buf.append(data, max_buf)).inspect_err(|_| self.conn.reset_request_stream(sid))?; } st.pending_fin |= fin; self.bidi_in.insert(sid, st, self.conn.has_active_stream(sid)); return Ok(()); }
            let use_buf = !st.buf.is_empty();
            if use_buf { self.check_stream_buf_cap(st.buf.len(), data.len()).and_then(|()| st.buf.append(data, max_buf)).inspect_err(|_| self.conn.reset_request_stream(sid))?; }
            let had_data = !data.is_empty() || use_buf;
            let (pos, blocked) = Self::drain_bidi_slice(&mut self.conn, sid, if use_buf { st.buf.as_slice() } else { data }, fin, &mut st.remaining_data, on_event).inspect_err(|_| self.conn.reset_request_stream(sid))?;
            if use_buf { st.buf.consume(pos); } else if pos < data.len() { self.check_stream_buf_cap(0, data.len() - pos).and_then(|()| st.buf.append(&data[pos..], max_buf)).inspect_err(|_| self.conn.reset_request_stream(sid))?; }
            if blocked { st.pending_fin = fin; self.bidi_in.insert(sid, st, self.conn.has_active_stream(sid)); return Ok(()); }
            if !st.buf.is_empty() || st.remaining_data > 0 { if fin { self.conn.reset_request_stream(sid); return Err(H3Error::FrameError); } self.bidi_in.insert(sid, st, self.conn.has_active_stream(sid)); }
            else if fin && !had_data { let was_active = self.conn.has_active_stream(sid); self.conn.finish_request_stream(sid)?; if was_active && !self.conn.is_stream_blocked(sid) { on_event(H3Event::Data { stream_id: sid, data: &[], fin: true }, &self.conn); } }
            Ok(())
        }
        fn handle_bidi_data<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, sid: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
            if let Some(session_id) = self.conn.webtransport_bidi_session(sid) { if !data.is_empty() || fin { on_event(H3Event::WebTransportBidiData { stream_id: sid, session_id, data, fin }, &self.conn); } let _ = fin.then(|| self.conn.reset_request_stream(sid)); return Ok(()); }
            if (self.ext.as_deref().is_some_and(|e| e.pending_wt_bidi.contains_key(sid)) || (!self.conn.has_active_stream(sid) && !self.bidi_in.contains(sid) && self.conn.active_webtransport_session_count() > 0 && ((sid & 0x03) == 0x01 || data.first() == Some(&0x40)))) && self.handle_wt_bidi_open_cold(sid, data, fin, on_event)? { return Ok(()); }
            let st = match self.bidi_in.remove(sid) { Some(st) => st, None => { bail_if!(!self.conn.has_active_stream(sid) && self.conn.active_stream_count() + self.bidi_in.unstarted_count() >= self.conn.config().max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded); BidiStreamState::default() } }; self.drain_bidi_state(sid, st, data, fin, on_event)
        }
        fn isolate_bidi_stream_error<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, err: H3Error) { self.reset_bidi_stream(sid); let code = err.h3_error_code(); let _ = transport.reset_stream(sid, code); let _ = transport.stop_sending(sid, code); }
        #[doc = "Processes a [`TransportEvent`], invoking `on_event` for every decoded [`H3Event`], flushing QPACK decoder instructions, and propagating connection/stream errors."] pub fn process_event<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, event: TransportEvent<'_>, mut on_event: F) -> Result<(), H3Error> {
            let mut err_stream_id = None;
            let res = match event {
                TransportEvent::UniStreamClosed { stream_id } => self.conn.close_uni_stream(stream_id).map(|()| self.release_uni_stream(stream_id)),
                TransportEvent::UniStreamData { stream_id, data, fin } => self.handle_uni_data(transport, stream_id, data, fin, &mut on_event).and_then(|()| self.flush_decoder_out(transport)),
                TransportEvent::BidiStreamData { stream_id, data, fin } => { err_stream_id = Some(stream_id); self.handle_bidi_data(stream_id, data, fin, &mut on_event) }
                TransportEvent::BidiStreamReset { stream_id, error_code } => { self.bidi_in.remove(stream_id); self.bidi_out.remove(stream_id); self.bidi_out_state.remove(stream_id); let ev = self.conn.on_stream_reset(stream_id, error_code); on_event(ev, &self.conn); self.flush_decoder_out(transport) }
                TransportEvent::Datagram { data } => self.conn.feed_datagram(data).map(|ev| on_event(ev, &self.conn)),
                TransportEvent::HandshakeAlpn { alpn } => self.conn.lifecycle_mut().on_handshake_alpn(alpn), TransportEvent::HandshakeConfirmed => self.conn.lifecycle_mut().confirm_handshake(),
                TransportEvent::AddressValidated => { self.conn.lifecycle_mut().validate_address(); Ok(()) } TransportEvent::ZeroRttPacket { header } => self.conn.lifecycle_mut().on_zero_rtt_packet(&header),
                TransportEvent::ConnectionClose { frame } => { self.conn.lifecycle_mut().on_connection_close(&frame); Ok(()) } TransportEvent::StatelessReset => { self.conn.lifecycle_mut().on_stateless_reset(); Ok(()) }
            };
            if let Err(e) = res { if let Some(sid) = err_stream_id.filter(|_| e.is_stream_error()) { self.isolate_bidi_stream_error(transport, sid, e); self.flush_decoder_out(transport)?; } else if e.is_connection_error() && e != H3Error::ConnectionClosed { let _ = transport.close_connection(e.h3_error_code(), &[]); } return Err(e); }
            if err_stream_id.is_some() { self.flush_decoder_out(transport)?; } Ok(())
        }
        #[doc = "Sends `STOP_SENDING` for a non-critical peer unidirectional stream and releases its tracked slot."] pub fn stop_sending_uni_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, code: H3ErrorCode) -> Result<(), H3Error> { self.conn.close_uni_stream(sid)?; self.release_uni_stream(sid); transport.stop_sending(sid, code).map_err(|_| H3Error::ConnectionClosed) }
        #[doc = "Opens the local HTTP/3 Control unidirectional stream (`stream_id`) and sends the initial `SETTINGS` frame."] pub fn open_local_control_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64) -> Result<usize, H3Error> { self.tx_wire_buf.clear(); self.conn.encode_local_control_stream(&mut self.tx_wire_buf)?; self.local_control_stream_id = Some(sid); let max_buf = self.max_frame_buf(); Self::send_or_queue_uni(transport, sid, &mut self.pending_control_out, &self.tx_wire_buf, max_buf) }
        fn send_control_frame<T: QuicTransport, F: FnOnce(&mut H3Connection, &mut Vec<u8>) -> Result<usize, H3Error>>(&mut self, transport: &mut T, encode: F) -> Result<usize, H3Error> { self.conn.ensure_app_data()?; let ctrl_id = self.local_control_stream_id.ok_or(H3Error::IdError)?; self.tx_wire_buf.clear(); encode(&mut self.conn, &mut self.tx_wire_buf)?; let max_buf = self.max_frame_buf(); Self::send_or_queue_uni(transport, ctrl_id, &mut self.pending_control_out, &self.tx_wire_buf, max_buf) }
        #[doc = "Sends a graceful `GOAWAY` frame on the local Control stream, enforcing monotonic IDs."] pub fn send_goaway<T: QuicTransport>(&mut self, transport: &mut T, id: u64) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, b| c.encode_goaway(id, b)) }
        #[doc = "Sends RFC 9114 §5.2 Phase-1 graceful `GOAWAY` on the local Control stream."] pub fn send_graceful_goaway_initial<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, b| c.encode_graceful_goaway_initial(b)) }
        #[doc = "Sends RFC 9114 §5.2 Phase-2 graceful `GOAWAY` on the local Control stream."] pub fn send_graceful_goaway_final<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, b| c.encode_graceful_goaway_final(b)) }
        #[doc = "Sends an RFC 9218 `PRIORITY_UPDATE` frame on the local Control stream (client role only)."] pub fn send_priority_update<T: QuicTransport>(&mut self, transport: &mut T, is_push: bool, element_id: u64, val: &[u8]) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, b| c.encode_priority_update(is_push, element_id, val, b)) }
        #[doc = "Sends an RFC 9412 `ORIGIN` (`0x0c`) frame on the local Control stream (server role only)."] pub fn send_origin<T: QuicTransport>(&mut self, transport: &mut T, origins: &[&[u8]]) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, b| c.encode_origin(origins, b)) }
        #[doc = "Sends a `MAX_PUSH_ID` frame on the local Control stream (client role only)."] pub fn send_max_push_id<T: QuicTransport>(&mut self, transport: &mut T, push_id: u64) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, b| c.encode_max_push_id(push_id, b)) }
        #[doc = "Sends a `CANCEL_PUSH` frame on the local Control stream, enforcing `MAX_PUSH_ID` bounds."] pub fn send_cancel_push<T: QuicTransport>(&mut self, transport: &mut T, push_id: u64) -> Result<usize, H3Error> { self.send_control_frame(transport, |c, b| c.encode_cancel_push(push_id, b)) }
        #[doc = "Encodes and sends a server `PUSH_PROMISE` frame on request `stream_id` (server role only)."] pub fn send_push_promise<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, push_id: u64, headers: &[(&[u8], &[u8])]) -> Result<usize, H3Error> {
            self.conn.ensure_app_data()?; self.queue_tx_enc_buf(); if let Some(id) = self.local_qpack_encoder_stream_id && !self.pending_encoder_out.is_empty() { Self::flush_uni_queue(transport, id, &mut self.pending_encoder_out)?; }
            let enc_id = self.prepare_qpack_encoder_stream(); self.tx_wire_buf.clear(); self.conn.encode_push_promise(stream_id, push_id, headers, &mut self.tx_wire_buf, enc_id.map(|_| &mut self.tx_enc_buf))?;
            let wire = core::mem::take(&mut self.tx_wire_buf); let res = self.send_or_queue_bidi_parts(transport, stream_id, &wire, &[], false, false); self.tx_wire_buf = wire; let sent = res?; self.flush_qpack_encoder_stream(transport)?; Ok(sent)
        }
        #[doc = "Opens a server-initiated Push unidirectional stream (`uni_stream_id % 4 == 3`), writes its `0x01` + `push_id` header, and registers outbound push framing state."] pub fn open_push_stream<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, push_id: u64) -> Result<usize, H3Error> {
            bail_if!((uni_stream_id & 0x03) != 0x03, H3Error::IdError);
            if let Some(e) = self.ext.as_deref() { bail_if!(e.out_push_state.contains_key(uni_stream_id) || e.out_wt_uni.contains_key(uni_stream_id), H3Error::IdError); bail_if!(e.out_push_state.len() + e.out_wt_uni.len() >= self.conn.config().max_uni_streams, H3Error::MaxConcurrentStreamsExceeded); }
            let mut hdr = [0u8; 16]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr); self.conn.encode_push_stream_header(push_id, &mut sink)?;
            let sent = self.send_or_queue_ext_uni(transport, uni_stream_id, sink.as_slice(), &[], false)?;
            self.ext_mut().out_push_state.insert(uni_stream_id, OutPushState { push_id, out: OutStreamState::default() }); Ok(sent)
        }
        #[cold] #[inline(never)] fn send_push_headers_inner<T: QuicTransport, F: FnOnce(&mut H3Connection, &mut BoundedVecSink<'_>, Option<&mut Vec<u8>>) -> Result<(usize, Option<u64>, bool), H3Error>>(&mut self, transport: &mut T, uni_stream_id: u64, body: Option<&[u8]>, (fin, is_trailers): (bool, bool), encode: F) -> Result<usize, H3Error> {
            const SMALL_COALESCE_LIMIT: usize = 256;
            self.conn.ensure_app_data()?; bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected); bail_if!((uni_stream_id & 0x03) != 0x03, H3Error::IdError);
            let pst = self.ext.as_deref().and_then(|e| e.out_push_state.get(uni_stream_id).copied()).ok_or(H3Error::IdError)?;
            if is_trailers { bail_if!(pst.out.phase != OUT_PHASE_HEADERS, H3Error::FrameUnexpected); if let Some(exp) = pst.out.expected_body { bail_if!(pst.out.sent_body != exp, H3Error::ContentLengthMismatch); } }
            else { bail_if!(pst.out.phase == OUT_PHASE_FINISHED || pst.out.phase == OUT_PHASE_HEADERS, H3Error::FrameUnexpected); }
            let (body_len, max_payload) = (body.map_or(0, <[u8]>::len), self.conn.config().max_frame_payload_size);
            let (avail, data_wire_len) = (self.max_total_stream_buf().saturating_sub(self.buffered_stream_bytes()), Self::data_frames_wire_len(body_len, max_payload)?); bail_if!(data_wire_len > avail, H3Error::FrameTooLarge);
            self.queue_tx_enc_buf(); if let Some(id) = self.local_qpack_encoder_stream_id && !self.pending_encoder_out.is_empty() { Self::flush_uni_queue(transport, id, &mut self.pending_encoder_out)?; }
            let saved_blocked = if self.local_qpack_encoder_stream_id.is_some() && !self.pending_encoder_out.is_empty() { let p = self.conn.encoder().max_blocked_streams(); self.conn.encoder_mut().set_max_blocked_streams(0); Some(p) } else { None };
            let (max_hdr_wire, prev_enc_len, enc_id) = (avail - data_wire_len, self.tx_enc_buf.len(), self.prepare_qpack_encoder_stream()); self.tx_wire_buf.clear();
            let enc_res = { let mut sink = BoundedVecSink { buf: &mut self.tx_wire_buf, limit: max_hdr_wire }; encode(&mut self.conn, &mut sink, enc_id.map(|_| &mut self.tx_enc_buf)) };
            if let Some(p) = saved_blocked { self.conn.encoder_mut().set_max_blocked_streams(p); }
            let (_, expected_body, is_info) = match enc_res { Ok(v) => v, Err(e) => { if prev_enc_len == 0 && !self.local_qpack_encoder_opened && self.tx_enc_buf.len() <= 1 { self.tx_enc_buf.clear(); } return Err(if e == H3Error::BufferTooSmall { H3Error::FrameTooLarge } else { e }); } };
            let tail = match body.filter(|p| !p.is_empty()) { Some(p) if p.len() <= SMALL_COALESCE_LIMIT || p.len() > max_payload => { if let Err(e) = self.conn.encode_data(p, &mut self.tx_wire_buf) { self.queue_tx_enc_buf(); return Err(e); } &[] } Some(p) => { if let Err(e) = (H3FrameHeader { frame_type: H3FrameType::Data, length: p.len() as u64 }.encode(&mut self.tx_wire_buf)) { self.queue_tx_enc_buf(); return Err(e); } p } None => &[] };
            let wire = core::mem::take(&mut self.tx_wire_buf); let res = self.send_or_queue_ext_uni(transport, uni_stream_id, &wire, tail, fin); self.tx_wire_buf = wire;
            let sent = match res { Ok(n) => n, Err(e) => { self.queue_tx_enc_buf(); return Err(e); } }; self.flush_qpack_encoder_stream(transport)?;
            let phase = if fin || is_trailers { OUT_PHASE_FINISHED } else if is_info { OUT_PHASE_INFO } else { OUT_PHASE_HEADERS };
            if phase == OUT_PHASE_FINISHED && !self.ext.as_deref().is_some_and(|e| e.out_uni.contains_key(uni_stream_id)) { self.ext_mut().out_push_state.remove(uni_stream_id); self.conn.clear_push_priority(pst.push_id); }
            else if let Some(slot) = self.ext_mut().out_push_state.get_mut(uni_stream_id) { slot.out = OutStreamState { phase, expected_body: if is_trailers || is_info { None } else { expected_body }, sent_body: body_len as u64 }; }
            Ok(sent)
        }
        #[doc = "Encodes and sends a server Push response (`HEADERS` plus optional `DATA`) on opened push stream `uni_stream_id` (server role only)."] pub fn send_push_response<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> { let blen = body.map_or(0, <[u8]>::len); self.send_push_headers_inner(transport, uni_stream_id, body, (fin, false), |c, w, e| c.encode_push_headers_checked(uni_stream_id, headers, blen, fin, w, e)) }
        #[doc = "Encodes and sends a server Push response with per-header [`IndexingMode`] controls on opened push stream `uni_stream_id` (server role only)."] pub fn send_push_response_with_modes<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> { let blen = body.map_or(0, <[u8]>::len); self.send_push_headers_inner(transport, uni_stream_id, body, (fin, false), |c, w, e| c.encode_push_headers_with_modes_checked(uni_stream_id, headers, blen, fin, w, e)) }
        #[doc = "Sends a streaming `DATA` frame chunk (auto-chunked to `max_frame_payload_size`) on opened push stream `uni_stream_id`, optionally terminating with `FIN` (server role only)."] pub fn send_push_data<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
            const SMALL_COALESCE_LIMIT: usize = 256;
            self.conn.ensure_app_data()?; bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected); bail_if!((uni_stream_id & 0x03) != 0x03, H3Error::IdError);
            let mut pst = self.ext.as_deref().and_then(|e| e.out_push_state.get(uni_stream_id).copied()).ok_or(H3Error::IdError)?;
            bail_if!(pst.out.phase != OUT_PHASE_HEADERS, H3Error::FrameUnexpected);
            let next_sent = pst.out.sent_body.checked_add(payload.len() as u64).ok_or(H3Error::ContentLengthMismatch)?;
            if let Some(exp) = pst.out.expected_body { bail_if!(next_sent > exp || (fin && next_sent != exp), H3Error::ContentLengthMismatch); }
            let max_payload = self.conn.config().max_frame_payload_size;
            let sent = if payload.is_empty() { self.send_or_queue_ext_uni(transport, uni_stream_id, &[], &[], fin)? }
            else if payload.len() > max_payload { bail_if!(Self::data_frames_wire_len(payload.len(), max_payload)? > self.max_total_stream_buf(), H3Error::FrameTooLarge); self.tx_wire_buf.clear(); self.conn.encode_data(payload, &mut self.tx_wire_buf)?; let wire = core::mem::take(&mut self.tx_wire_buf); let res = self.send_or_queue_ext_uni(transport, uni_stream_id, &wire, &[], fin); self.tx_wire_buf = wire; res? }
            else if payload.len() <= SMALL_COALESCE_LIMIT { let mut stack_buf = [0u8; SMALL_COALESCE_LIMIT + 16]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut stack_buf); self.conn.encode_data(payload, &mut sink)?; self.send_or_queue_ext_uni(transport, uni_stream_id, sink.as_slice(), &[], fin)? }
            else { let mut hdr = [0u8; 16]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr); H3FrameHeader { frame_type: H3FrameType::Data, length: payload.len() as u64 }.encode(&mut sink)?; self.send_or_queue_ext_uni(transport, uni_stream_id, sink.as_slice(), payload, fin)? };
            pst.out.sent_body = next_sent; if fin { pst.out.phase = OUT_PHASE_FINISHED; }
            if fin && !self.ext.as_deref().is_some_and(|e| e.out_uni.contains_key(uni_stream_id)) { self.ext_mut().out_push_state.remove(uni_stream_id); self.conn.clear_push_priority(pst.push_id); }
            else if let Some(slot) = self.ext_mut().out_push_state.get_mut(uni_stream_id) { *slot = pst; }
            Ok(sent)
        }
        #[doc = "Sends trailing `HEADERS` with `FIN = true` on opened push stream `uni_stream_id` (server role only)."] pub fn send_push_trailers<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, trailers: &[(&[u8], &[u8])]) -> Result<usize, H3Error> { self.send_push_headers_inner(transport, uni_stream_id, None, (true, true), |c, w, e| c.encode_push_trailers_checked(uni_stream_id, trailers, 0, true, w, e)) }
        #[doc = "Opens an outbound WebTransport unidirectional stream (`0x54` + `session_id`) for an active WebTransport session."] pub fn open_webtransport_uni_stream<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, session_id: u64) -> Result<usize, H3Error> {
            self.conn.ensure_app_data()?; bail_if!((uni_stream_id & 0x03) != if self.conn.role() == H3Role::Client { 0x02 } else { 0x03 } || !self.conn.is_webtransport_session(session_id), H3Error::IdError);
            if let Some(e) = self.ext.as_deref() { bail_if!(e.out_wt_uni.contains_key(uni_stream_id) || e.out_push_state.contains_key(uni_stream_id), H3Error::IdError); bail_if!(e.out_push_state.len() + e.out_wt_uni.len() >= self.conn.config().max_uni_streams, H3Error::MaxConcurrentStreamsExceeded); }
            let mut hdr = [0u8; 16]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr); encode_webtransport_uni_header(session_id, &mut sink)?;
            let sent = self.send_or_queue_ext_uni(transport, uni_stream_id, sink.as_slice(), &[], false)?;
            self.ext_mut().out_wt_uni.insert(uni_stream_id, session_id); Ok(sent)
        }
        #[doc = "Writes payload bytes (and optional `FIN`) to an opened outbound WebTransport unidirectional stream."] pub fn send_webtransport_uni_data<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, data: &[u8], fin: bool) -> Result<usize, H3Error> {
            self.conn.ensure_app_data()?; let session_id = self.ext.as_deref().and_then(|e| e.out_wt_uni.get(uni_stream_id).copied()).ok_or(H3Error::IdError)?; bail_if!(!self.conn.is_webtransport_session(session_id), H3Error::IdError);
            let sent = self.send_or_queue_ext_uni(transport, uni_stream_id, data, &[], fin)?;
            if fin && !self.ext.as_deref().is_some_and(|e| e.out_uni.contains_key(uni_stream_id)) { self.ext_mut().out_wt_uni.remove(uni_stream_id); }
            Ok(sent)
        }
        #[doc = "Opens an outbound WebTransport bidirectional stream (`0x41` + `session_id`) for an active WebTransport session."] pub fn open_webtransport_bidi_stream<T: QuicTransport>(&mut self, transport: &mut T, bidi_stream_id: u64, session_id: u64) -> Result<usize, H3Error> {
            self.conn.ensure_app_data()?; bail_if!((bidi_stream_id & 0x03) != if self.conn.role() == H3Role::Client { 0x00 } else { 0x01 } || !self.conn.is_webtransport_session(session_id) || self.bidi_out_state.contains_key(bidi_stream_id), H3Error::IdError);
            if let Some(e) = self.ext.as_deref() { bail_if!(e.out_wt_bidi.contains_key(bidi_stream_id), H3Error::IdError); bail_if!(e.out_wt_bidi.len() >= self.conn.metadata_cap(), H3Error::MaxConcurrentStreamsExceeded); }
            let mut hdr = [0u8; 16]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr); encode_webtransport_bidi_header(session_id, &mut sink)?;
            let sent = self.send_or_queue_bidi_parts(transport, bidi_stream_id, sink.as_slice(), &[], false, false)?;
            self.ext_mut().out_wt_bidi.insert(bidi_stream_id, session_id); Ok(sent)
        }
        #[doc = "Writes payload bytes (and optional `FIN`) to a locally opened or peer-opened WebTransport bidirectional stream."] pub fn send_webtransport_bidi_data<T: QuicTransport>(&mut self, transport: &mut T, bidi_stream_id: u64, data: &[u8], fin: bool) -> Result<usize, H3Error> {
            self.conn.ensure_app_data()?;
            let session_id = self.ext.as_deref().and_then(|e| e.out_wt_bidi.get(bidi_stream_id).copied()).or_else(|| self.conn.webtransport_bidi_session(bidi_stream_id)).ok_or(H3Error::IdError)?;
            bail_if!(!self.conn.is_webtransport_session(session_id), H3Error::IdError);
            let sent = self.send_or_queue_bidi_parts(transport, bidi_stream_id, data, &[], fin, false)?;
            if fin && let Some(e) = self.ext.as_deref_mut() { e.out_wt_bidi.remove(bidi_stream_id); }
            Ok(sent)
        }
        #[doc = "Encodes an RFC 9297 [`Capsule`] into an HTTP/3 `DATA` frame and sends it on an active Extended CONNECT bidirectional stream."] pub fn send_capsule<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, capsule: &Capsule<'_>, fin: bool) -> Result<usize, H3Error> {
            self.conn.ensure_app_data()?; bail_if!((stream_id & 0x03) != 0x00, H3Error::IdError); bail_if!(!self.conn.is_connect_stream(stream_id), H3Error::FrameUnexpected);
            let mut stack_buf = [0u8; 256]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut stack_buf);
            match encode_capsule(capsule, &mut sink) { Ok(_) => self.send_data(transport, stream_id, sink.as_slice(), fin), Err(H3Error::BufferTooSmall) => { let mut buf = Vec::new(); encode_capsule(capsule, &mut buf)?; self.send_data(transport, stream_id, &buf, fin) } Err(e) => Err(e) }
        }
        #[doc = "Encodes and sends an RFC 9297 HTTP/3 Datagram associated with client-initiated bidirectional `stream_id`."] pub fn send_datagram<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, payload: &[u8]) -> Result<usize, H3Error> { self.conn.ensure_app_data()?; bail_if!(!self.conn.h3_datagram_enabled(), H3Error::SettingsError); self.tx_wire_buf.clear(); encode_h3_datagram(sid, payload, &mut self.tx_wire_buf)?; if let Some(max_dg) = transport.max_datagram_size() { bail_if!(self.tx_wire_buf.len() > max_dg, H3Error::FrameTooLarge); } transport.send_datagram(&self.tx_wire_buf).map_err(|_| H3Error::ConnectionClosed) }
        fn queue_tx_enc_buf(&mut self) { if self.tx_enc_buf.is_empty() { return; } else if self.local_qpack_encoder_stream_id.is_none() || (!self.local_qpack_encoder_opened && self.tx_enc_buf.len() <= 1) { self.tx_enc_buf.clear(); return; } let cap = self.max_qpack_buf().max(self.pending_encoder_out.len().saturating_add(self.tx_enc_buf.len())); let _ = self.pending_encoder_out.append(&self.tx_enc_buf, cap); self.local_qpack_encoder_opened = true; self.tx_enc_buf.clear(); }
        fn prepare_qpack_encoder_stream(&mut self) -> Option<u64> {
            let enc_id = self.local_qpack_encoder_stream_id?; if self.pending_encoder_out.len() >= self.max_qpack_buf() { return None; }
            if !self.local_qpack_encoder_opened && self.tx_enc_buf.is_empty() { let _ = UniStreamType::QpackEncoder.encode(&mut self.tx_enc_buf); }
            let peer_cap = usize::try_from(self.conn.peer_settings().qpack_max_table_capacity).unwrap_or(usize::MAX); let cap = peer_cap.min(self.conn.config().qpack_max_table_capacity);
            if cap != self.conn.encoder().dynamic_table().max_capacity() { self.conn.encoder_mut().set_max_table_capacity(cap, None); } self.conn.encoder_mut().set_peer_max_table_capacity(peer_cap); Some(enc_id)
        }
        fn flush_qpack_encoder_stream<T: QuicTransport>(&mut self, transport: &mut T) -> Result<(), H3Error> { self.queue_tx_enc_buf(); if let Some(id) = self.local_qpack_encoder_stream_id && !self.pending_encoder_out.is_empty() { Self::flush_uni_queue(transport, id, &mut self.pending_encoder_out)?; } Ok(()) }
        fn send_headers_inner<T: QuicTransport, F: FnOnce(&mut H3Connection, &mut BoundedVecSink<'_>, Option<&mut Vec<u8>>) -> Result<(usize, Option<u64>, bool), H3Error>>(&mut self, transport: &mut T, sid: u64, body: Option<&[u8]>, (fin, is_trailers): (bool, bool), encode: F) -> Result<usize, H3Error> {
            const SMALL_COALESCE_LIMIT: usize = 256; self.conn.ensure_app_data()?; bail_if!((sid & 0x03) != 0x00, H3Error::IdError); bail_if!(self.bidi_out.has_queued_fin(sid), H3Error::FrameUnexpected);
            let st = self.bidi_out_state.get(sid).copied().unwrap_or_default();
            if is_trailers { bail_if!(st.phase != OUT_PHASE_HEADERS, H3Error::FrameUnexpected); if let Some(exp) = st.expected_body { bail_if!(st.sent_body != exp, H3Error::ContentLengthMismatch); } } else { bail_if!(st.phase == OUT_PHASE_FINISHED || st.phase == OUT_PHASE_HEADERS, H3Error::FrameUnexpected); }
            let (body_len, max_payload) = (body.map_or(0, <[u8]>::len), self.conn.config().max_frame_payload_size);
            if !self.bidi_out.entries.contains_key(sid) { bail_if!(self.bidi_out.len() >= self.conn.metadata_cap(), H3Error::MaxConcurrentStreamsExceeded); }
            let (avail, data_wire_len) = (self.max_total_stream_buf().saturating_sub(self.buffered_stream_bytes()), Self::data_frames_wire_len(body_len, max_payload)?); bail_if!(data_wire_len > avail, H3Error::FrameTooLarge);
            self.queue_tx_enc_buf(); if let Some(id) = self.local_qpack_encoder_stream_id && !self.pending_encoder_out.is_empty() { Self::flush_uni_queue(transport, id, &mut self.pending_encoder_out)?; }
            let saved_blocked = if self.local_qpack_encoder_stream_id.is_some() && !self.pending_encoder_out.is_empty() { let p = self.conn.encoder().max_blocked_streams(); self.conn.encoder_mut().set_max_blocked_streams(0); Some(p) } else { None };
            let (max_hdr_wire, prev_enc_len, enc_id) = (avail - data_wire_len, self.tx_enc_buf.len(), self.prepare_qpack_encoder_stream()); self.tx_wire_buf.clear();
            let enc_res = { let mut sink = BoundedVecSink { buf: &mut self.tx_wire_buf, limit: max_hdr_wire }; encode(&mut self.conn, &mut sink, enc_id.map(|_| &mut self.tx_enc_buf)) };
            if let Some(p) = saved_blocked { self.conn.encoder_mut().set_max_blocked_streams(p); }
            let (_, expected_body, is_info) = match enc_res { Ok(v) => v, Err(e) => { if prev_enc_len == 0 && !self.local_qpack_encoder_opened && self.tx_enc_buf.len() <= 1 { self.tx_enc_buf.clear(); } return Err(if e == H3Error::BufferTooSmall { H3Error::FrameTooLarge } else { e }); } };
            let tail = match body.filter(|p| !p.is_empty()) { Some(p) if p.len() <= SMALL_COALESCE_LIMIT || p.len() > max_payload => { if let Err(e) = self.conn.encode_data(p, &mut self.tx_wire_buf) { self.queue_tx_enc_buf(); return Err(e); } &[] } Some(p) => { if let Err(e) = (H3FrameHeader { frame_type: H3FrameType::Data, length: p.len() as u64 }.encode(&mut self.tx_wire_buf)) { self.queue_tx_enc_buf(); return Err(e); } p } None => &[] };
            let wire = core::mem::take(&mut self.tx_wire_buf); let res = self.send_or_queue_bidi_parts(transport, sid, &wire, tail, fin, false); self.tx_wire_buf = wire;
            let sent = match res { Ok(n) => n, Err(e) => { self.queue_tx_enc_buf(); return Err(e); } }; self.flush_qpack_encoder_stream(transport)?;
            let phase = if fin || is_trailers { OUT_PHASE_FINISHED } else if is_info { OUT_PHASE_INFO } else { OUT_PHASE_HEADERS };
            self.record_out_state(sid, OutStreamState { phase, expected_body: if is_trailers || is_info { None } else { expected_body }, sent_body: body_len as u64 }); Ok(sent)
        }
        #[inline] fn merge_response_priority_headers<'a>(&mut self, stream_id: u64, headers: impl Iterator<Item = (&'a [u8], &'a [u8])>) {
            let (mut prio, mut updated) = (None::<H3Priority>, false);
            for (k, v) in headers {
                if k == b"priority" {
                    let base = *prio.get_or_insert_with(|| self.conn.stream_priority(stream_id));
                    if let Some(m) = merge_priority_header(base, v) { prio = Some(m); updated = true; }
                }
            }
            if updated && let Some(p) = prio { self.set_stream_priority(stream_id, p); }
        }
        define_send_hdr_methods! {
            "Encodes and sends a `HEADERS` frame on bidirectional `stream_id`." => send_headers(headers: &[(&[u8], &[u8])], fin: bool) => (None, fin, false, encode_headers_checked, headers);
            "Encodes and sends a `HEADERS` frame on bidirectional `stream_id` with per-header [`IndexingMode`] controls." => send_headers_with_modes(headers: &[(&[u8], &[u8], IndexingMode)], fin: bool) => (None, fin, false, encode_headers_with_modes_checked, headers);
            "Encodes an HTTP/3 request (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id` (client role only)." => send_request(@role Client, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) => (body, fin, false, encode_headers_checked, headers);
            "Encodes an HTTP/3 request with per-header [`IndexingMode`] controls and sends it on `stream_id` (client role only)." => send_request_with_modes(@role Client, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) => (body, fin, false, encode_headers_with_modes_checked, headers);
            "Sends a trailing `HEADERS` frame on `stream_id` with `FIN = true`." => send_trailers(trailers: &[(&[u8], &[u8])]) => (None, true, true, encode_trailers_checked, trailers);
            "Sends a trailing `HEADERS` frame on `stream_id` with per-header [`IndexingMode`] controls and `FIN = true`." => send_trailers_with_modes(trailers: &[(&[u8], &[u8], IndexingMode)]) => (None, true, true, encode_trailers_with_modes_checked, trailers);
        }
        #[doc = "Encodes an HTTP/3 response (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id` (server role only), merging any valid outbound `priority` response headers per RFC 9218 §8."] pub fn send_response<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
            bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
            self.merge_response_priority_headers(stream_id, headers.iter().copied());
            let blen = body.map_or(0, <[u8]>::len);
            self.send_headers_inner(transport, stream_id, body, (fin, false), |c, w, e| c.encode_headers_checked(stream_id, headers, blen, fin, w, e))
        }
        #[doc = "Encodes an HTTP/3 response with per-header [`IndexingMode`] controls and sends it on `stream_id` (server role only), merging any valid outbound `priority` response headers per RFC 9218 §8."] pub fn send_response_with_modes<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
            bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
            self.merge_response_priority_headers(stream_id, headers.iter().map(|&(k, v, _)| (k, v)));
            let blen = body.map_or(0, <[u8]>::len);
            self.send_headers_inner(transport, stream_id, body, (fin, false), |c, w, e| c.encode_headers_with_modes_checked(stream_id, headers, blen, fin, w, e))
        }
        #[doc = "Encodes and sends an HTTP/3 response on `stream_id` (server role only) with an explicit RFC 9218 [`H3Priority`] override (the explicit `priority` argument takes precedence over any `priority` response header)."] pub fn send_response_with_priority<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool, priority: H3Priority) -> Result<usize, H3Error> {
            bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
            self.set_stream_priority(stream_id, priority);
            let blen = body.map_or(0, <[u8]>::len);
            self.send_headers_inner(transport, stream_id, body, (fin, false), |c, w, e| c.encode_headers_checked(stream_id, headers, blen, fin, w, e))
        }
        #[doc = "Encodes and sends an HTTP/3 response with per-header [`IndexingMode`] controls on `stream_id` (server role only) with an explicit RFC 9218 [`H3Priority`] override (the explicit `priority` argument takes precedence over any `priority` response header)."] pub fn send_response_with_modes_and_priority<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool, priority: H3Priority) -> Result<usize, H3Error> {
            bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
            self.set_stream_priority(stream_id, priority);
            let blen = body.map_or(0, <[u8]>::len);
            self.send_headers_inner(transport, stream_id, body, (fin, false), |c, w, e| c.encode_headers_with_modes_checked(stream_id, headers, blen, fin, w, e))
        }
        #[doc = "Sends a streaming `DATA` frame chunk (auto-chunked to `max_frame_payload_size`) on `stream_id` without copying single-frame payloads into an intermediate heap staging buffer."] pub fn send_data<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
            const SMALL_COALESCE_LIMIT: usize = 256;
            self.conn.ensure_app_data()?; bail_if!((sid & 0x03) != 0x00, H3Error::IdError);
            let mut st = self.bidi_out_state.get(sid).copied().unwrap_or_default(); bail_if!(st.phase != OUT_PHASE_HEADERS, H3Error::FrameUnexpected);
            let next_sent = st.sent_body.checked_add(payload.len() as u64).ok_or(H3Error::ContentLengthMismatch)?;
            if let Some(exp) = st.expected_body { bail_if!(next_sent > exp || (fin && next_sent != exp), H3Error::ContentLengthMismatch); }
            let max_payload = self.conn.config().max_frame_payload_size;
            let sent = if payload.is_empty() { self.send_or_queue_bidi_parts(transport, sid, &[], &[], fin, false)? }
            else if payload.len() > max_payload { bail_if!(Self::data_frames_wire_len(payload.len(), max_payload)? > self.max_total_stream_buf(), H3Error::FrameTooLarge); self.tx_wire_buf.clear(); self.conn.encode_data(payload, &mut self.tx_wire_buf)?; let wire = core::mem::take(&mut self.tx_wire_buf); let res = self.send_or_queue_bidi_parts(transport, sid, &wire, &[], fin, true); self.tx_wire_buf = wire; res? }
            else if payload.len() <= SMALL_COALESCE_LIMIT { let mut stack_buf = [0u8; SMALL_COALESCE_LIMIT + 16]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut stack_buf); self.conn.encode_data(payload, &mut sink)?; self.send_or_queue_bidi_parts(transport, sid, sink.as_slice(), &[], fin, true)? }
            else { let mut hdr = [0u8; 16]; let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr); H3FrameHeader { frame_type: H3FrameType::Data, length: payload.len() as u64 }.encode(&mut sink)?; self.send_or_queue_bidi_parts(transport, sid, sink.as_slice(), payload, fin, true)? };
            st.sent_body = next_sent; if fin { st.phase = OUT_PHASE_FINISHED; } self.record_out_state(sid, st); Ok(sent)
        }
        #[doc = "Resets `stream_id` locally and notifies `transport` with `error_code`, flushing any QPACK cancellation."] pub fn reset_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, code: H3ErrorCode) -> Result<(), H3Error> { self.reset_bidi_stream(sid); self.flush_decoder_out(transport)?; transport.reset_stream(sid, code).map_err(|_| H3Error::ConnectionClosed) }
    }

    #[cfg(feature = "tokio-quiche")] #[doc = "Minimal [`QuicTransport`] adapter wrapping a mutable [`tokio_quiche::quic::QuicheConnection`] with O(1) stream dispatch."] pub struct TokioQuicheTransport<'a> { conn: &'a mut tokio_quiche::quic::QuicheConnection }
    #[cfg(feature = "tokio-quiche")] impl core::fmt::Debug for TokioQuicheTransport<'_> { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.debug_struct("TokioQuicheTransport").field("is_established", &self.conn.is_established()).field("is_closed", &self.conn.is_closed()).finish_non_exhaustive() } }
    #[cfg(feature = "tokio-quiche")] impl<'a> TokioQuicheTransport<'a> {
        #[doc = "Wraps a mutable `tokio-quiche` connection handle."] #[inline] pub fn new(conn: &'a mut tokio_quiche::quic::QuicheConnection) -> Self { Self { conn } }
        #[doc = "Returns a shared reference to the underlying `tokio-quiche` connection."] #[inline] pub fn connection(&self) -> &tokio_quiche::quic::QuicheConnection { self.conn }
        #[doc = "Returns a mutable reference to the underlying `tokio-quiche` connection."] #[inline] pub fn connection_mut(&mut self) -> &mut tokio_quiche::quic::QuicheConnection { self.conn }
        #[doc = "Synchronizes QUIC handshake/ALPN/0-RTT/close lifecycle state from `tokio-quiche` into `driver`."] pub fn sync_lifecycle(&mut self, driver: &mut H3TransportDriver) -> Result<(), H3Error> {
            if self.conn.is_closed() { if !driver.connection().lifecycle().is_closed() { let frame = match self.conn.peer_error().or_else(|| self.conn.local_error()) { Some(pe) if pe.is_app => ConnectionCloseFrame::Application { error_code: pe.error_code, reason: &pe.reason }, Some(pe) => ConnectionCloseFrame::Transport { error_code: pe.error_code, frame_type: 0, reason: &pe.reason }, None => ConnectionCloseFrame::Application { error_code: H3ErrorCode::NoError.as_u64(), reason: &[] } }; driver.connection_mut().lifecycle_mut().on_connection_close(&frame); } driver.clear_on_close(); return Ok(()); }
            let alpn = self.conn.application_proto(); if !alpn.is_empty() && !driver.connection().lifecycle().alpn_h3_negotiated() { driver.connection_mut().lifecycle_mut().on_handshake_alpn(alpn)?; }
            if !self.conn.is_established() && self.conn.is_in_early_data() && !driver.connection().lifecycle().zero_rtt_accepted() && driver.connection().lifecycle().zero_rtt_policy() != crate::quic::ZeroRttPolicy::Disabled { driver.connection_mut().lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: crate::quic::QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 })?; }
            if self.conn.is_established() && !driver.connection().lifecycle().handshake_confirmed() { driver.connection_mut().lifecycle_mut().confirm_handshake()?; } Ok(())
        }
        #[doc = "Drains all currently queued inbound QUIC `DATAGRAM` frames into `driver` using `scratch`."] pub fn poll_datagrams<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, scratch: &mut [u8], mut on_event: F) -> Result<(), H3Error> {
            bail_if!(scratch.is_empty(), H3Error::BufferTooSmall);
            loop { match self.conn.dgram_recv(scratch) { Ok(len) => if let Err(e) = driver.process_event(self, TransportEvent::Datagram { data: &scratch[..len] }, &mut on_event) && e.is_connection_error() { return Err(e); } Err(Qe::Done) => break, Err(Qe::BufferTooShort) => return Err(H3Error::BufferTooSmall), Err(_) => return Err(H3Error::ConnectionClosed) } } Ok(())
        }
        #[doc = "Drains all currently readable QUIC streams and inbound datagrams into `driver` using `scratch`, syncing lifecycle state and isolating single-stream errors."] pub fn poll_readable<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, scratch: &mut [u8], mut on_event: F) -> Result<(), H3Error> {
            bail_if!(scratch.is_empty(), H3Error::BufferTooSmall); self.sync_lifecycle(driver)?; self.poll_datagrams(driver, scratch, &mut on_event)?;
            for stream_id in self.conn.readable() {
                let is_uni = (stream_id & 0x02) != 0;
                loop { match self.conn.stream_recv(stream_id, scratch) {
                    Ok((len, fin)) => { if !self.conn.is_established() && self.conn.is_in_early_data() && driver.connection().lifecycle().zero_rtt_policy() == crate::quic::ZeroRttPolicy::Disabled { if is_uni { let _ = self.stop_sending(stream_id, H3Error::ZeroRttReplayRejected.h3_error_code()); driver.release_uni_stream(stream_id); } else { driver.isolate_bidi_stream_error(self, stream_id, H3Error::ZeroRttReplayRejected); } break; } let ev = if is_uni { TransportEvent::UniStreamData { stream_id, data: &scratch[..len], fin } } else { TransportEvent::BidiStreamData { stream_id, data: &scratch[..len], fin } }; match driver.process_event(self, ev, &mut on_event) { Ok(()) => if fin { break; }, Err(e) if e.is_stream_error() => break, Err(e) => return Err(e) } }
                    Err(Qe::Done) => break, Err(Qe::StreamReset(code) | Qe::StreamStopped(code)) => { let ev = if is_uni { TransportEvent::UniStreamClosed { stream_id } } else { TransportEvent::BidiStreamReset { stream_id, error_code: H3ErrorCode::from_u64(code) } }; if let Err(e) = driver.process_event(self, ev, &mut on_event) && e.is_connection_error() { return Err(e); } break; } Err(_) => return Err(H3Error::ConnectionClosed),
                } }
            } Ok(())
        }
    }
    #[cfg(feature = "tokio-quiche")] impl QuicTransport for TokioQuicheTransport<'_> {
        type Error = Qe;
        #[inline] fn is_stream_error(&self, err: &Qe) -> bool { matches!(err, Qe::StreamStopped(_) | Qe::StreamReset(_)) }
        #[inline] fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, Qe> { match self.conn.stream_send(sid, data, false) { Ok(n) => Ok(n), Err(Qe::Done | Qe::StreamLimit) => Ok(0), Err(e) => Err(e) } }
        #[inline] fn send_uni_stream_fin(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, Qe> { if data.is_empty() && !fin { return Ok(0); } match self.conn.stream_send(sid, data, fin) { Ok(n) => Ok(n), Err(Qe::Done | Qe::StreamLimit) => Ok(0), Err(e) => Err(e) } }
        #[inline] fn send_uni_fin(&mut self, sid: u64) -> Result<bool, Qe> { match self.conn.stream_send(sid, &[], true) { Ok(_) => Ok(true), Err(Qe::Done | Qe::StreamLimit) => Ok(false), Err(e) => Err(e) } }
        #[inline] fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, Qe> { if data.is_empty() && !fin { return Ok(0); } match self.conn.stream_send(sid, data, fin) { Ok(n) => Ok(n), Err(Qe::Done | Qe::StreamLimit) => Ok(0), Err(e) => Err(e) } }
        #[inline] fn send_bidi_fin(&mut self, sid: u64) -> Result<bool, Qe> { match self.conn.stream_send(sid, &[], true) { Ok(_) => Ok(true), Err(Qe::Done | Qe::StreamLimit) => Ok(false), Err(e) => Err(e) } }
        #[inline] fn close_connection(&mut self, code: H3ErrorCode, reason: &[u8]) -> Result<(), Qe> { match self.conn.close(true, code.as_u64(), reason) { Ok(()) | Err(Qe::Done) => Ok(()), Err(e) => Err(e) } }
        #[inline] fn reset_stream(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), Qe> { match self.conn.stream_shutdown(sid, Qs::Write, code.as_u64()) { Ok(()) | Err(Qe::Done) => Ok(()), Err(e) => Err(e) } }
        #[inline] fn stop_sending(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), Qe> { match self.conn.stream_shutdown(sid, Qs::Read, code.as_u64()) { Ok(()) | Err(Qe::Done) => Ok(()), Err(e) => Err(e) } }
        #[inline] fn send_datagram(&mut self, data: &[u8]) -> Result<usize, Qe> { match self.conn.dgram_send(data) { Ok(()) => Ok(data.len()), Err(Qe::Done) => Ok(0), Err(e) => Err(e) } }
        #[inline] fn max_datagram_size(&self) -> Option<usize> { self.conn.dgram_max_writable_len() }
    }
}
