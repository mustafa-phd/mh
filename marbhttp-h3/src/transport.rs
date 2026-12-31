//! QUIC transport integration layer (`QuicTransport`, `H3TransportDriver`, and optional `TokioQuicheTransport`)
//! with invariant-preserving buffer accounting, RFC 9218 O(1) priority scheduling, and backpressure retention.
//!
//! ```
//! use marbhttp_h3::{H3Config, H3Connection, H3ErrorCode, H3TransportDriver, QuicTransport};
//! #[derive(Default)]
//! struct DummyTransport(Vec<(u64, Vec<u8>)>);
//! impl QuicTransport for DummyTransport {
//!     type Error = ();
//!     fn send_uni_stream(&mut self, id: u64, data: &[u8]) -> Result<usize, ()> { self.0.push((id, data.to_vec())); Ok(data.len()) }
//!     fn send_bidi_stream(&mut self, _: u64, data: &[u8], _: bool) -> Result<usize, ()> { Ok(data.len()) }
//!     fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> { Ok(()) }
//! }
//! let mut drv = H3TransportDriver::with_seed(H3Connection::with_seed_established(H3Config::new(), 0x55), 0x55);
//! let mut tr = DummyTransport::default();
//! drv.open_local_control_stream(&mut tr, 3).unwrap();
//! assert_eq!(drv.local_control_stream_id(), Some(3));
//! assert_eq!(tr.0.len(), 1);
//! ```

use crate::{
    conn::{H3Connection, H3Event, H3Role},
    conn_state::{
        BidiStreamState, CursorBuf, CursorBufExt, H3PriorityScheduler, OutStreamState, PendingOutEntry, StalledList, TransportBidiState, WtFcMetric, NOT_STALLED, OUT_PHASE_FINISHED, OUT_PHASE_HEADERS, OUT_PHASE_INFO,
    },
    error::{H3Error, H3ErrorCode},
    frame::{
        capsule_wire_parts, decode_webtransport_bidi_header, encode_capsule, encode_webtransport_bidi_header, encode_webtransport_uni_header, Capsule, H3FrameHeader, H3FrameType, H3Priority, UniStreamType,
        WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE,
    },
    qlog::{H3ConnectionStats, H3QlogObserver},
    qpack::{IndexingMode, QpackDecoderInstruction},
    quic::{ConnectionCloseFrame, QuicPacketHeader},
    varint::{decode_varint, encode_varint_vec, varint_len, MAX_VARINT},
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{IntMap, IntSet, IntrusiveLink, IntrusiveList},
    BoundedVecSink,
};
#[cfg(feature = "tokio-quiche")]
use tokio_quiche::quiche::{Error as Qe, Shutdown as Qs};
const FRAME_HEADER_OVERHEAD: usize = 16;
const MAX_QPACK_DECODER_BUF: usize = 1024;
const MAX_OUT_ERR_RETRIES: u8 = 2;
type ExtUniPrefix<'a, R> = Option<(Option<R>, &'a [u8])>;
type CheckedHdrOut = (usize, Option<u64>, bool, Option<H3Priority>);
type SendHdrEncodeFn<'a> = &'a mut dyn FnMut(&mut H3Connection, &mut BoundedVecSink<'_>, Option<&mut Vec<u8>>) -> Result<CheckedHdrOut, H3Error>;
type EncodedHdrBody<'a> = (&'a [u8], Option<u64>, bool, Option<H3Priority>);
struct RestoreGuard<'a, T, V, F: FnOnce(&mut T, V)> {
    target: &'a mut T,
    val: Option<V>,
    restore: Option<F>,
}
impl<'a, T, V, F: FnOnce(&mut T, V)> RestoreGuard<'a, T, V, F> {
    #[inline(always)]
    fn new(target: &'a mut T, val: V, restore: F) -> Self {
        Self { target, val: Some(val), restore: Some(restore) }
    }
    #[inline(always)]
    fn parts_mut(&mut self) -> (&mut T, Option<&mut V>) {
        (self.target, self.val.as_mut())
    }
}
impl<T, V, F: FnOnce(&mut T, V)> Drop for RestoreGuard<'_, T, V, F> {
    #[inline]
    fn drop(&mut self) {
        if let (Some(v), Some(f)) = (self.val.take(), self.restore.take()) {
            f(self.target, v);
        }
    }
}
trait PrioOutQueue {
    fn is_prio_empty(&self) -> bool;
    fn has_active(&self) -> bool;
    fn next_scheduled(&mut self) -> Option<(u64, H3Priority)>;
    fn reprioritize_scheduled(&mut self, sid: u64, prio: H3Priority);
    fn get_out_mut(&mut self, sid: u64) -> Option<&mut PendingOutEntry>;
    fn sub_out_bytes(&mut self, consumed: usize);
    fn mark_stalled(&mut self, sid: u64);
    fn take_done(&mut self, sid: u64);
    fn drop_out(&mut self, sid: u64);
    fn requeue_all_stalled(&mut self);
}
impl PrioOutQueue for TransportBidiState {
    #[inline]
    fn is_prio_empty(&self) -> bool {
        self.out_queue_is_empty()
    }
    #[inline]
    fn has_active(&self) -> bool {
        self.has_active_out()
    }
    #[inline]
    fn next_scheduled(&mut self) -> Option<(u64, H3Priority)> {
        self.next_scheduled()
    }
    #[inline]
    fn reprioritize_scheduled(&mut self, sid: u64, prio: H3Priority) {
        self.reprioritize(sid, prio);
    }
    #[inline]
    fn get_out_mut(&mut self, sid: u64) -> Option<&mut PendingOutEntry> {
        self.get_out_mut(sid)
    }
    #[inline]
    fn sub_out_bytes(&mut self, consumed: usize) {
        self.sub_out_bytes(consumed);
    }
    #[inline]
    fn mark_stalled(&mut self, sid: u64) {
        self.mark_stalled(sid);
    }
    #[inline]
    fn take_done(&mut self, sid: u64) {
        let _ = self.take_out_queue_entry(sid);
    }
    #[inline]
    fn drop_out(&mut self, sid: u64) {
        self.remove_out(sid);
    }
    #[inline]
    fn requeue_all_stalled(&mut self) {
        self.requeue_all_stalled();
    }
}
fn flush_all_bidi<T: QuicTransport>(tb: &mut TransportBidiState, transport: &mut T, conn: &mut H3Connection, allow_requeue: bool) -> Result<usize, H3Error> {
    flush_prio_queue::<false, T, _, _>(
        tb,
        transport,
        conn,
        allow_requeue,
        |c, sid| Some(c.stream_priority(sid)),
        |c, sid| {
            c.clear_stream_priority(sid);
            c.mark_wt_bidi_fin(sid, true);
        },
        |c, sid| {
            c.clear_stream_priority(sid);
            if c.is_webtransport_session(sid) {
                c.close_webtransport_session(sid);
            }
            c.mark_wt_bidi_fin(sid, true);
        },
    )
}
fn flush_prio_queue<const IS_UNI: bool, T: QuicTransport, Q: PrioOutQueue, C>(
    q: &mut Q, transport: &mut T, ctx: &mut C, allow_requeue: bool, mut get_prio: impl FnMut(&C, u64) -> Option<H3Priority>, mut on_fin: impl FnMut(&mut C, u64), mut on_drop: impl FnMut(&mut C, u64),
) -> Result<usize, H3Error> {
    if q.is_prio_empty() {
        return Ok(0);
    }
    if allow_requeue {
        q.requeue_all_stalled();
    } else if !q.has_active() {
        return Ok(0);
    }
    let (mut total, mut first_err) = (0usize, None);
    while let Some((sid, sched_prio)) = q.next_scheduled() {
        let Some(actual_prio) = get_prio(ctx, sid) else {
            q.take_done(sid);
            on_drop(ctx, sid);
            continue;
        };
        if actual_prio != sched_prio {
            q.reprioritize_scheduled(sid, actual_prio);
            continue;
        }
        let Some(entry) = q.get_out_mut(sid) else {
            q.take_done(sid);
            continue;
        };
        let (had_fin, before_len) = (entry.fin, entry.buf.len());
        let step = if actual_prio.incremental {
            OutStreamQueue::flush_step::<IS_UNI, T>(transport, sid, &mut entry.buf, &mut entry.fin)
        } else {
            OutStreamQueue::flush_entry::<IS_UNI, T>(transport, sid, &mut entry.buf, &mut entry.fin).map(|n| (n, false))
        };
        let (consumed, rem) = (before_len.saturating_sub(entry.buf.len()), !entry.buf.is_empty() || entry.fin);
        let retries_after = match &step {
            Ok((n, progressed)) => {
                if *n > 0 || *progressed {
                    entry.err_retries = 0;
                }
                entry.err_retries
            }
            Err(e) if !e.is_stream_error() => {
                entry.err_retries = entry.err_retries.saturating_add(1);
                entry.err_retries
            }
            Err(_) => entry.err_retries,
        };
        q.sub_out_bytes(consumed);
        match step {
            Ok((n, progressed)) => {
                total += n;
                if rem {
                    if !progressed {
                        q.mark_stalled(sid);
                    }
                } else {
                    q.take_done(sid);
                    if had_fin {
                        on_fin(ctx, sid);
                    }
                }
            }
            Err(e) if e.is_stream_error() => {
                q.drop_out(sid);
                on_drop(ctx, sid);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                if rem && retries_after < MAX_OUT_ERR_RETRIES {
                    q.mark_stalled(sid);
                } else {
                    q.drop_out(sid);
                    on_drop(ctx, sid);
                }
            }
        }
    }
    first_err.map_or(Ok(total), Err)
}
#[inline(always)]
const fn max_data_payload_for_capacity(cap: usize) -> usize {
    if cap >= 1_073_741_833 {
        cap - 9
    } else if cap >= 1_073_741_829 {
        1_073_741_823
    } else if cap >= 16_389 {
        cap - 5
    } else if cap >= 16_386 {
        16_383
    } else if cap >= 67 {
        cap - 3
    } else if cap >= 65 {
        63
    } else {
        cap.saturating_sub(2)
    }
}
#[inline]
fn accum_prefix<const N: usize>(prev: ([u8; N], u8), data: &[u8]) -> ([u8; N], usize, usize) {
    let (mut hdr, prev_len) = (prev.0, prev.1 as usize);
    let take = data.len().min(N - prev_len);
    hdr[prev_len..prev_len + take].copy_from_slice(&data[..take]);
    (hdr, prev_len, prev_len + take)
}
#[derive(Clone, Debug, Default)]
struct OutStreamQueue {
    entries: IntMap<PendingOutEntry>,
    sched: H3PriorityScheduler,
    stalled_buf: StalledList,
    total_bytes: usize,
}
impl OutStreamQueue {
    #[inline]
    fn with_seed(seed: u64) -> Self {
        Self { entries: IntMap::with_seed(seed), sched: H3PriorityScheduler::with_seed(seed), stalled_buf: StalledList::new(), total_bytes: 0 }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    #[inline]
    const fn total_bytes(&self) -> usize {
        self.total_bytes
    }
    #[inline]
    fn contains(&self, sid: u64) -> bool {
        self.entries.contains_key(sid)
    }
    #[inline]
    fn get_entry(entries: &mut IntMap<PendingOutEntry>, sid: u64) -> Option<&mut PendingOutEntry> {
        entries.get_mut(sid)
    }
    #[inline]
    fn remove_stalled_at(&mut self, pos: u32) {
        self.stalled_buf.remove_at(pos, &mut self.entries, Self::get_entry);
    }
    #[inline]
    fn take_entry(&mut self, sid: u64) -> Option<PendingOutEntry> {
        let e = self.entries.remove(sid)?;
        self.total_bytes = self.total_bytes.saturating_sub(e.buf.len());
        if e.stalled_pos != NOT_STALLED {
            self.remove_stalled_at(e.stalled_pos);
        }
        self.sched.remove(sid);
        Some(e)
    }
    #[inline]
    fn remove(&mut self, sid: u64) {
        let _ = self.take_entry(sid);
    }
    #[inline]
    fn insert_and_enqueue(&mut self, sid: u64, entry: PendingOutEntry, prio: H3Priority) {
        self.total_bytes = self.total_bytes.saturating_add(entry.buf.len());
        if let Some(prev) = self.entries.insert(sid, entry) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.buf.len());
            if prev.stalled_pos != NOT_STALLED {
                self.remove_stalled_at(prev.stalled_pos);
            }
        }
        self.sched.push(sid, prio);
    }
    #[inline]
    fn reprioritize(&mut self, sid: u64, prio: H3Priority) {
        self.sched.reprioritize(sid, prio);
    }
    #[inline]
    fn mark_writable(&mut self, sid: u64) {
        self.stalled_buf.mark_writable(sid, Some(&mut self.sched), &mut self.entries, Self::get_entry);
    }
    #[inline]
    fn map_tx_err<T: QuicTransport>(transport: &T, e: T::Error) -> H3Error {
        if transport.is_stream_error(&e) {
            H3Error::StreamStopped
        } else {
            H3Error::ConnectionClosed
        }
    }
    #[inline]
    fn flush_step<const IS_UNI: bool, T: QuicTransport>(transport: &mut T, sid: u64, buf: &mut CursorBuf, pending_fin: &mut bool) -> Result<(usize, bool), H3Error> {
        let slice = buf.as_slice();
        if slice.is_empty() {
            return if !*pending_fin {
                Ok((0, false))
            } else {
                match if IS_UNI { transport.send_uni_fin(sid) } else { transport.send_bidi_fin(sid) } {
                    Ok(true) => {
                        *pending_fin = false;
                        Ok((0, true))
                    }
                    Ok(false) => Ok((0, false)),
                    Err(e) => Err(Self::map_tx_err(transport, e)),
                }
            };
        }
        match if IS_UNI { transport.send_uni_stream_fin(sid, slice, *pending_fin) } else { transport.send_bidi_stream(sid, slice, *pending_fin) } {
            Ok(0) => Ok((0, false)),
            Ok(n) => {
                let adv = n.min(slice.len());
                if *pending_fin && adv == slice.len() {
                    *pending_fin = false;
                }
                buf.consume(adv);
                Ok((adv, true))
            }
            Err(e) => Err(Self::map_tx_err(transport, e)),
        }
    }
    fn flush_entry<const IS_UNI: bool, T: QuicTransport>(transport: &mut T, sid: u64, buf: &mut CursorBuf, pending_fin: &mut bool) -> Result<usize, H3Error> {
        let mut total = 0usize;
        while !buf.is_empty() || *pending_fin {
            let (adv, progressed) = Self::flush_step::<IS_UNI, T>(transport, sid, buf, pending_fin)?;
            total += adv;
            if !progressed {
                break;
            }
        }
        Ok(total)
    }
}
impl PrioOutQueue for OutStreamQueue {
    #[inline]
    fn is_prio_empty(&self) -> bool {
        self.entries.is_empty()
    }
    #[inline]
    fn has_active(&self) -> bool {
        self.sched.active_len() > 0
    }
    #[inline]
    fn next_scheduled(&mut self) -> Option<(u64, H3Priority)> {
        self.sched.next_stream()
    }
    #[inline]
    fn reprioritize_scheduled(&mut self, sid: u64, prio: H3Priority) {
        self.sched.reprioritize(sid, prio);
    }
    #[inline]
    fn get_out_mut(&mut self, sid: u64) -> Option<&mut PendingOutEntry> {
        self.entries.get_mut(sid)
    }
    #[inline]
    fn sub_out_bytes(&mut self, consumed: usize) {
        self.total_bytes = self.total_bytes.saturating_sub(consumed);
    }
    #[inline]
    fn mark_stalled(&mut self, sid: u64) {
        self.stalled_buf.mark_stalled(sid, Some(&mut self.sched), self.entries.get_mut(sid));
    }
    #[inline]
    fn take_done(&mut self, sid: u64) {
        let _ = self.take_entry(sid);
    }
    #[inline]
    fn drop_out(&mut self, sid: u64) {
        let _ = self.take_entry(sid);
    }
    #[inline]
    fn requeue_all_stalled(&mut self) {
        self.stalled_buf.requeue_all(Some(&mut self.sched), &mut self.entries, Self::get_entry);
    }
}

/// Stream- and connection-level transport event delivered from a QUIC implementation into [`H3TransportDriver`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportEvent<'a> {
    #[doc = "Bytes received on a peer-initiated unidirectional stream (`stream_id % 4 == 2` for server, `3` for client)."]
    UniStreamData {
        #[doc = "QUIC unidirectional stream ID."]
        stream_id: u64,
        #[doc = "Payload bytes read from the QUIC stream."]
        data: &'a [u8],
        #[doc = "Whether the stream reached `FIN`."]
        fin: bool,
    },
    #[doc = "Peer-initiated unidirectional stream was closed or reset."]
    UniStreamClosed {
        #[doc = "QUIC unidirectional stream ID."]
        stream_id: u64,
    },
    #[doc = "Peer reset a peer-initiated unidirectional stream with an HTTP/3 error code (`RESET_STREAM`)."]
    UniStreamReset {
        #[doc = "QUIC unidirectional stream ID."]
        stream_id: u64,
        #[doc = "HTTP/3 error code reported by peer."]
        error_code: H3ErrorCode,
    },
    #[doc = "Peer sent `STOP_SENDING` on a locally initiated unidirectional stream with an HTTP/3 error code."]
    UniStreamStopped {
        #[doc = "QUIC unidirectional stream ID."]
        stream_id: u64,
        #[doc = "HTTP/3 error code reported by peer."]
        error_code: H3ErrorCode,
    },
    #[doc = "Bytes received on a client-initiated bidirectional stream (`stream_id % 4 == 0`)."]
    BidiStreamData {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "Payload bytes read from the QUIC stream."]
        data: &'a [u8],
        #[doc = "Whether the stream reached `FIN`."]
        fin: bool,
    },
    #[doc = "Peer reset a bidirectional stream with an HTTP/3 error code."]
    BidiStreamReset {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "HTTP/3 error code reported by peer."]
        error_code: H3ErrorCode,
    },
    #[doc = "Peer sent `STOP_SENDING` on a bidirectional stream, aborting only our outbound half while keeping the readable half open."]
    BidiStreamStopSending {
        #[doc = "QUIC bidirectional stream ID."]
        stream_id: u64,
        #[doc = "HTTP/3 error code reported by peer."]
        error_code: H3ErrorCode,
    },
    #[doc = "Incoming RFC 9297 HTTP/3 Datagram payload from a QUIC `DATAGRAM` frame."]
    Datagram {
        #[doc = "Raw HTTP/3 datagram bytes (quarter stream ID + payload)."]
        data: &'a [u8],
    },
    #[doc = "TLS 1.3 ALPN negotiated during the QUIC handshake."]
    HandshakeAlpn {
        #[doc = "Negotiated ALPN token (must be `b\"h3\"`)."]
        alpn: &'a [u8],
    },
    #[doc = "QUIC TLS 1.3 handshake confirmed (transitions lifecycle to `1-RTT`)."]
    HandshakeConfirmed,
    #[doc = "Peer IP address validated (lifts RFC 9000 §8.1 3x anti-amplification limit)."]
    AddressValidated,
    #[doc = "Incoming QUIC `0-RTT` early-data packet header."]
    ZeroRttPacket {
        #[doc = "Parsed QUIC `0-RTT` Long Header."]
        header: QuicPacketHeader<'a>,
    },
    #[doc = "Incoming QUIC `CONNECTION_CLOSE` frame."]
    ConnectionClose {
        #[doc = "Parsed transport or application close frame."]
        frame: ConnectionCloseFrame<'a>,
    },
    #[doc = "Verified QUIC Stateless Reset received from peer."]
    StatelessReset,
}
macro_rules! define_send_hdr_methods {
    ($($doc:literal => $fn_name:ident($(@push $is_push:expr,)? $(@role $role:ident,)? $(@merge_prio $merge:expr,)? $(@prio $prio:ident,)? $(@fast_pairs $fp:tt,)? $($arg:ident: $ty:ty),+) => ($body_expr:expr, $fin_expr:expr, $is_trl:expr, $enc_m:ident, $hdr_arg:ident);)*) => {
        $(#[doc = $doc] #[inline] pub fn $fn_name<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, $($arg: $ty),+) -> Result<usize, H3Error> { $(bail_if!(self.conn.role() != H3Role::$role, H3Error::FrameUnexpected);)? const MERGE_PRIO: bool = define_send_hdr_methods!(@flag $($merge)?); let (body, fin) = ($body_expr, $fin_expr); let blen = body.map_or(0, <[u8]>::len); $(define_send_hdr_methods!(@try_fast $fp, self, transport, stream_id, $hdr_arg, body, fin, MERGE_PRIO);)? self.send_headers_common::<{ define_send_hdr_methods!(@flag $($is_push)?) }, MERGE_PRIO, T, _>(transport, stream_id, body, (fin, $is_trl), define_send_hdr_methods!(@opt $($prio)?), |c, w, e| c.$enc_m(stream_id, $hdr_arg, blen, fin, w, e.map(|v| v as &mut dyn marbhttp_header_secure::ByteSink))) })*
    };
    (@try_fast yes, $self:ident, $tr:ident, $sid:ident, $hdrs:ident, $body:ident, $fin:ident, $merge:expr) => {
        if let Some(res) = $self.try_send_headers_cached_fast::<$merge, T>($tr, $sid, $hdrs, $body, $fin) {
            return res;
        }
    };
    (@flag) => { false }; (@flag $b:expr) => { $b };
    (@opt) => { None }; (@opt $p:ident) => { Some($p) };
}

#[doc = "Zero-dependency abstraction over a QUIC transport (e.g. `tokio-quiche`, `quiche`, or in-memory mock)."]
pub trait QuicTransport {
    #[doc = "Transport-specific I/O error type."]
    type Error;
    #[doc = "Writes `data` to a local unidirectional QUIC stream (e.g. Control or QPACK Decoder stream)."]
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error>;
    #[doc = "Writes `data` to a local unidirectional QUIC stream, optionally setting `FIN`. Custom implementors using outbound Server Push or WebTransport `FIN` must override this method because the default fallback delegates to [`Self::send_uni_stream`] and ignores `fin`."]
    #[inline]
    fn send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], _fin: bool) -> Result<usize, Self::Error> {
        self.send_uni_stream(stream_id, data)
    }
    #[doc = "Sends an empty `FIN` on a local unidirectional QUIC stream, returning `Ok(true)` if accepted or `Ok(false)` if blocked by QUIC flow control. Custom implementors using outbound Server Push or WebTransport `FIN` should override this method alongside [`Self::send_uni_stream_fin`]."]
    #[inline]
    fn send_uni_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> {
        self.send_uni_stream_fin(stream_id, &[], true).map(|_| true)
    }
    #[doc = "Writes `data` to a bidirectional QUIC stream, optionally setting `FIN`."]
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error>;
    #[doc = "Sends an empty `FIN` on bidirectional `stream_id`, returning `Ok(true)` if accepted or `Ok(false)` if blocked by QUIC flow control."]
    fn send_bidi_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> {
        self.send_bidi_stream(stream_id, &[], true).map(|_| true)
    }
    #[doc = "Closes the QUIC connection with an HTTP/3 application error code and reason phrase."]
    fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error>;
    #[doc = "Resets a bidirectional QUIC stream with an HTTP/3 application error code (optional, no-op by default)."]
    fn reset_stream(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> {
        Ok(())
    }
    #[doc = "Sends a QUIC `STOP_SENDING` frame for a peer-initiated stream (optional, no-op by default)."]
    fn stop_sending(&mut self, _stream_id: u64, _error_code: H3ErrorCode) -> Result<(), Self::Error> {
        Ok(())
    }
    #[doc = "Sends an RFC 9221 / RFC 9297 QUIC `DATAGRAM` frame payload (optional, no-op by default)."]
    fn send_datagram(&mut self, _data: &[u8]) -> Result<usize, Self::Error> {
        Ok(0)
    }
    #[doc = "Sends an RFC 9221 / RFC 9297 QUIC `DATAGRAM` frame composed of `prefix` followed by `payload` without copying large payloads when overridden."]
    #[inline]
    fn send_datagram_parts(&mut self, prefix: &[u8], payload: &[u8]) -> Result<usize, Self::Error> {
        send_datagram_parts_default(self, prefix, payload)
    }
    #[doc = "Returns the maximum writable QUIC `DATAGRAM` payload size in bytes, if supported by the transport."]
    fn max_datagram_size(&self) -> Option<usize> {
        None
    }
    #[doc = "Returns the number of bytes currently writable on `stream_id` under QUIC flow control, if supported by the transport."]
    #[inline]
    fn stream_capacity(&mut self, _stream_id: u64) -> Option<usize> {
        None
    }
    #[doc = "Propagates RFC 9218 HTTP/3 [`H3Priority`] for `stream_id` to the underlying QUIC transport (optional, no-op by default)."]
    #[inline]
    fn set_stream_priority(&mut self, _stream_id: u64, _priority: H3Priority) -> Result<(), Self::Error> {
        Ok(())
    }
    #[doc = "Returns `true` if `err` from a stream write is stream-scoped (e.g. `StreamStopped`) rather than connection-fatal."]
    #[inline]
    fn is_stream_error(&self, _err: &Self::Error) -> bool {
        false
    }
    #[doc = "Returns the maximum number of UDP GSO segments supported per transmit batch (`1` when GSO is unavailable)."]
    #[inline]
    fn max_gso_segments(&self) -> usize {
        1
    }
    #[doc = "Transmits a contiguous UDP GSO packet batch with per-segment size `segment_size`, returning bytes accepted (optional, no-op by default)."]
    #[inline]
    fn send_packet_batch(&mut self, _batch: &[u8], _segment_size: usize) -> Result<usize, Self::Error> {
        Ok(0)
    }
}

#[derive(Clone, Copy)]
enum TransportIoErr {
    Connection,
    Stream,
}
trait DynQuicTransport {
    fn dyn_send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, TransportIoErr>;
    fn dyn_send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, TransportIoErr>;
    fn dyn_send_uni_fin(&mut self, stream_id: u64) -> Result<bool, TransportIoErr>;
    fn dyn_send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, TransportIoErr>;
    fn dyn_send_bidi_fin(&mut self, stream_id: u64) -> Result<bool, TransportIoErr>;
    fn dyn_close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), TransportIoErr>;
    fn dyn_reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), TransportIoErr>;
    fn dyn_stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), TransportIoErr>;
    fn dyn_send_datagram(&mut self, data: &[u8]) -> Result<usize, TransportIoErr>;
    fn dyn_send_datagram_parts(&mut self, prefix: &[u8], payload: &[u8]) -> Result<usize, TransportIoErr>;
    fn dyn_max_datagram_size(&self) -> Option<usize>;
    fn dyn_stream_capacity(&mut self, stream_id: u64) -> Option<usize>;
    fn dyn_set_stream_priority(&mut self, stream_id: u64, priority: H3Priority) -> Result<(), TransportIoErr>;
    fn dyn_max_gso_segments(&self) -> usize;
    fn dyn_send_packet_batch(&mut self, batch: &[u8], segment_size: usize) -> Result<usize, TransportIoErr>;
}
impl<T: QuicTransport + ?Sized> DynQuicTransport for T {
    #[inline]
    fn dyn_send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, TransportIoErr> {
        QuicTransport::send_uni_stream(self, stream_id, data).map_err(|e| if self.is_stream_error(&e) { TransportIoErr::Stream } else { TransportIoErr::Connection })
    }
    #[inline]
    fn dyn_send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, TransportIoErr> {
        QuicTransport::send_uni_stream_fin(self, stream_id, data, fin).map_err(|e| if self.is_stream_error(&e) { TransportIoErr::Stream } else { TransportIoErr::Connection })
    }
    #[inline]
    fn dyn_send_uni_fin(&mut self, stream_id: u64) -> Result<bool, TransportIoErr> {
        QuicTransport::send_uni_fin(self, stream_id).map_err(|e| if self.is_stream_error(&e) { TransportIoErr::Stream } else { TransportIoErr::Connection })
    }
    #[inline]
    fn dyn_send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, TransportIoErr> {
        QuicTransport::send_bidi_stream(self, stream_id, data, fin).map_err(|e| if self.is_stream_error(&e) { TransportIoErr::Stream } else { TransportIoErr::Connection })
    }
    #[inline]
    fn dyn_send_bidi_fin(&mut self, stream_id: u64) -> Result<bool, TransportIoErr> {
        QuicTransport::send_bidi_fin(self, stream_id).map_err(|e| if self.is_stream_error(&e) { TransportIoErr::Stream } else { TransportIoErr::Connection })
    }
    #[inline]
    fn dyn_close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), TransportIoErr> {
        QuicTransport::close_connection(self, error_code, reason).map_err(|_| TransportIoErr::Connection)
    }
    #[inline]
    fn dyn_reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), TransportIoErr> {
        QuicTransport::reset_stream(self, stream_id, error_code).map_err(|_| TransportIoErr::Connection)
    }
    #[inline]
    fn dyn_stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), TransportIoErr> {
        QuicTransport::stop_sending(self, stream_id, error_code).map_err(|_| TransportIoErr::Connection)
    }
    #[inline]
    fn dyn_send_datagram(&mut self, data: &[u8]) -> Result<usize, TransportIoErr> {
        QuicTransport::send_datagram(self, data).map_err(|e| if self.is_stream_error(&e) { TransportIoErr::Stream } else { TransportIoErr::Connection })
    }
    #[inline]
    fn dyn_send_datagram_parts(&mut self, prefix: &[u8], payload: &[u8]) -> Result<usize, TransportIoErr> {
        QuicTransport::send_datagram_parts(self, prefix, payload).map_err(|e| if self.is_stream_error(&e) { TransportIoErr::Stream } else { TransportIoErr::Connection })
    }
    #[inline]
    fn dyn_max_datagram_size(&self) -> Option<usize> {
        QuicTransport::max_datagram_size(self)
    }
    #[inline]
    fn dyn_stream_capacity(&mut self, stream_id: u64) -> Option<usize> {
        QuicTransport::stream_capacity(self, stream_id)
    }
    #[inline]
    fn dyn_set_stream_priority(&mut self, stream_id: u64, priority: H3Priority) -> Result<(), TransportIoErr> {
        QuicTransport::set_stream_priority(self, stream_id, priority).map_err(|e| if self.is_stream_error(&e) { TransportIoErr::Stream } else { TransportIoErr::Connection })
    }
    #[inline]
    fn dyn_max_gso_segments(&self) -> usize {
        QuicTransport::max_gso_segments(self)
    }
    #[inline]
    fn dyn_send_packet_batch(&mut self, batch: &[u8], segment_size: usize) -> Result<usize, TransportIoErr> {
        QuicTransport::send_packet_batch(self, batch, segment_size).map_err(|_| TransportIoErr::Connection)
    }
}
struct DynTransportRef<'a>(&'a mut dyn DynQuicTransport);
impl QuicTransport for DynTransportRef<'_> {
    type Error = TransportIoErr;
    #[inline]
    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.0.dyn_send_uni_stream(stream_id, data)
    }
    #[inline]
    fn send_uni_stream_fin(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.0.dyn_send_uni_stream_fin(stream_id, data, fin)
    }
    #[inline]
    fn send_uni_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> {
        self.0.dyn_send_uni_fin(stream_id)
    }
    #[inline]
    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.0.dyn_send_bidi_stream(stream_id, data, fin)
    }
    #[inline]
    fn send_bidi_fin(&mut self, stream_id: u64) -> Result<bool, Self::Error> {
        self.0.dyn_send_bidi_fin(stream_id)
    }
    #[inline]
    fn close_connection(&mut self, error_code: H3ErrorCode, reason: &[u8]) -> Result<(), Self::Error> {
        self.0.dyn_close_connection(error_code, reason)
    }
    #[inline]
    fn reset_stream(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> {
        self.0.dyn_reset_stream(stream_id, error_code)
    }
    #[inline]
    fn stop_sending(&mut self, stream_id: u64, error_code: H3ErrorCode) -> Result<(), Self::Error> {
        self.0.dyn_stop_sending(stream_id, error_code)
    }
    #[inline]
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        self.0.dyn_send_datagram(data)
    }
    #[inline]
    fn send_datagram_parts(&mut self, prefix: &[u8], payload: &[u8]) -> Result<usize, Self::Error> {
        self.0.dyn_send_datagram_parts(prefix, payload)
    }
    #[inline]
    fn max_datagram_size(&self) -> Option<usize> {
        self.0.dyn_max_datagram_size()
    }
    #[inline]
    fn stream_capacity(&mut self, stream_id: u64) -> Option<usize> {
        self.0.dyn_stream_capacity(stream_id)
    }
    #[inline]
    fn set_stream_priority(&mut self, stream_id: u64, priority: H3Priority) -> Result<(), Self::Error> {
        self.0.dyn_set_stream_priority(stream_id, priority)
    }
    #[inline]
    fn is_stream_error(&self, err: &Self::Error) -> bool {
        matches!(err, TransportIoErr::Stream)
    }
    #[inline]
    fn max_gso_segments(&self) -> usize {
        self.0.dyn_max_gso_segments()
    }
    #[inline]
    fn send_packet_batch(&mut self, batch: &[u8], segment_size: usize) -> Result<usize, Self::Error> {
        self.0.dyn_send_packet_batch(batch, segment_size)
    }
}

#[inline(never)]
fn send_datagram_parts_default<T: QuicTransport + ?Sized>(transport: &mut T, prefix: &[u8], payload: &[u8]) -> Result<usize, T::Error> {
    const SMALL_DG: usize = 512;
    let total = prefix.len().saturating_add(payload.len());
    if total <= SMALL_DG {
        let mut buf = [0u8; SMALL_DG];
        buf[..prefix.len()].copy_from_slice(prefix);
        buf[prefix.len()..total].copy_from_slice(payload);
        return transport.send_datagram(&buf[..total]);
    }
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(prefix);
    buf.extend_from_slice(payload);
    transport.send_datagram(&buf)
}

#[derive(Clone, Debug, Default)]
struct PushInBuf {
    buf: CursorBuf,
    remaining_data: u64,
    pending_fin: bool,
}
#[derive(Clone, Copy, Debug, Default)]
struct OutPushState {
    push_id: u64,
    out: OutStreamState,
}
use crate::conn::id_opt;
const NO_ID: u64 = u64::MAX;
const FINISHED_MASK: u64 = (1u64 << 61) - 1;
const EXPLICIT_WRITABLE: u64 = 1u64 << 61;
const LOCAL_ENC_OPENED: u64 = 1u64 << 62;
const LOCAL_DEC_OPENED: u64 = 1u64 << 63;
#[derive(Clone, Debug)]
struct BufferedWtStream {
    session_id: u64,
    is_uni: bool,
    fin: bool,
    buf: CursorBuf,
    link: IntrusiveLink<u64>,
}
#[derive(Clone, Copy, Debug, Default)]
struct WtBufferedSessionQueue {
    list: IntrusiveList<u64>,
    len: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingUniKind {
    Type,
    PushId,
    WtUni,
}
#[derive(Clone, Copy, Debug)]
struct PendingUniPrefix {
    kind: PendingUniKind,
    buf: [u8; 8],
    len: u8,
}
#[derive(Clone, Debug)]
struct ExtTransportState {
    control_buf: CursorBuf,
    pending_control_out: CursorBuf,
    qpack_enc_buf: CursorBuf,
    qpack_dec_buf: CursorBuf,
    pending_encoder_out: CursorBuf,
    pending_decoder_out: CursorBuf,
    tx_enc_buf: Vec<u8>,
    unblocked_buf: Vec<u64>,
    unknown_uni_streams: IntSet,
    pending_uni: IntMap<PendingUniPrefix>,
    push_bufs: IntMap<PushInBuf>,
    in_push_bytes: usize,
    out_uni: OutStreamQueue,
    out_push_state: IntMap<OutPushState>,
    out_push_by_id: IntMap<u64>,
    out_ext_uni: IntMap<u64>,
    pending_wt_bidi: IntMap<([u8; 16], u8)>,
    wt_buffered_streams: IntMap<BufferedWtStream>,
    wt_buffered_by_session: IntMap<WtBufferedSessionQueue>,
    wt_buffered_bytes: usize,
    out_wt_uni: IntMap<u64>,
    aborted_wt_uni: IntSet,
    aborted_wt_bidi: IntSet,
    gso_batcher: crate::quic::QuicGsoBatcher,
}
impl ExtTransportState {
    #[cold]
    #[inline(never)]
    fn alloc_boxed(seed: u64) -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            control_buf: CursorBuf::default(),
            pending_control_out: CursorBuf::default(),
            qpack_enc_buf: CursorBuf::default(),
            qpack_dec_buf: CursorBuf::default(),
            pending_encoder_out: CursorBuf::default(),
            pending_decoder_out: CursorBuf::default(),
            tx_enc_buf: Vec::new(),
            unblocked_buf: Vec::new(),
            unknown_uni_streams: IntSet::with_seed(seed),
            pending_uni: IntMap::with_seed(seed),
            push_bufs: IntMap::with_seed(seed),
            in_push_bytes: 0,
            out_uni: OutStreamQueue::with_seed(seed),
            out_push_state: IntMap::with_seed(seed),
            out_push_by_id: IntMap::with_seed(seed),
            out_ext_uni: IntMap::with_seed(seed),
            pending_wt_bidi: IntMap::with_seed(seed),
            wt_buffered_streams: IntMap::with_seed(seed),
            wt_buffered_by_session: IntMap::with_seed(seed),
            wt_buffered_bytes: 0,
            out_wt_uni: IntMap::with_seed(seed),
            aborted_wt_uni: IntSet::with_seed(seed),
            aborted_wt_bidi: IntSet::with_seed(seed),
            gso_batcher: crate::quic::QuicGsoBatcher::default(),
        })
    }
    #[inline]
    fn take_pending_uni(&mut self, sid: u64, kind: PendingUniKind) -> Option<([u8; 8], u8)> {
        if self.pending_uni.get(sid).is_some_and(|p| p.kind == kind) {
            self.pending_uni.remove(sid).map(|p| (p.buf, p.len))
        } else {
            None
        }
    }
    #[inline]
    fn set_pending_uni(&mut self, sid: u64, kind: PendingUniKind, buf: [u8; 8], len: u8) {
        self.pending_uni.insert(sid, PendingUniPrefix { kind, buf, len });
    }
    #[inline]
    fn has_pending_uni(&self, sid: u64, kind: PendingUniKind) -> bool {
        self.pending_uni.get(sid).is_some_and(|p| p.kind == kind)
    }
    #[inline]
    fn wt_buffered_link_mut(m: &mut IntMap<BufferedWtStream>, k: u64) -> Option<&mut IntrusiveLink<u64>> {
        m.get_mut(k).map(|b| &mut b.link)
    }
    #[inline]
    fn insert_push_buf(&mut self, sid: u64, pbuf: PushInBuf) {
        self.in_push_bytes = self.in_push_bytes.saturating_add(pbuf.buf.len());
        if let Some(p) = self.push_bufs.insert(sid, pbuf) {
            self.in_push_bytes = self.in_push_bytes.saturating_sub(p.buf.len());
        }
    }
    #[inline]
    fn take_push_buf(&mut self, sid: u64) -> Option<PushInBuf> {
        let b = self.push_bufs.remove(sid)?;
        self.in_push_bytes = self.in_push_bytes.saturating_sub(b.buf.len());
        Some(b)
    }
    #[inline]
    fn insert_wt_buffered(&mut self, sid: u64, entry: BufferedWtStream) {
        let _ = self.take_wt_buffered(sid);
        let session_id = entry.session_id;
        self.wt_buffered_bytes = self.wt_buffered_bytes.saturating_add(entry.buf.len());
        self.wt_buffered_streams.insert(sid, entry);
        let q = self.wt_buffered_by_session.get_or_insert_with(session_id, WtBufferedSessionQueue::default);
        let link = q.list.link_tail(sid, &mut self.wt_buffered_streams, Self::wt_buffered_link_mut);
        q.len += 1;
        if let Some(e) = self.wt_buffered_streams.get_mut(sid) {
            e.link = link;
        }
    }
    #[inline]
    fn take_wt_buffered(&mut self, sid: u64) -> Option<BufferedWtStream> {
        let entry = self.wt_buffered_streams.remove(sid)?;
        self.wt_buffered_bytes = self.wt_buffered_bytes.saturating_sub(entry.buf.len());
        if let Some(q) = self.wt_buffered_by_session.get_mut(entry.session_id) {
            q.list.unlink_links(entry.link, &mut self.wt_buffered_streams, Self::wt_buffered_link_mut);
            q.len = q.len.saturating_sub(1);
            if q.len == 0 {
                self.wt_buffered_by_session.remove(entry.session_id);
            }
        }
        Some(entry)
    }
}

type TxPartsRem<'a> = (&'a [u8], &'a [u8], Option<H3Error>);

#[doc = "High-level driver that routes [`TransportEvent`]s from any [`QuicTransport`] into an [`H3Connection`]."]
#[derive(Clone, Debug)]
pub struct H3TransportDriver {
    conn: H3Connection,
    tx_wire_buf: Vec<u8>,
    local_control_stream_id: u64,
    local_qpack_encoder_stream_id: u64,
    local_qpack_decoder_stream_id: u64,
    ext: Option<Box<ExtTransportState>>,
    finished_contiguous: u64,
}
const _: () = assert!(core::mem::size_of::<H3TransportDriver>() <= 1024);

impl H3TransportDriver {
    #[doc = "Wraps an [`H3Connection`] in a transport driver, inheriting its hash seed."]
    pub fn new(conn: H3Connection) -> Self {
        let seed = conn.hash_seed();
        Self::with_seed(conn, seed)
    }
    #[doc = "Wraps an [`H3Connection`] in a transport driver with an explicit `no_std` hash `seed` for HashDoS resistance across all internal stream maps and sets."]
    pub fn with_seed(conn: H3Connection, seed: u64) -> Self {
        let ext = if seed == conn.hash_seed() { None } else { Some(ExtTransportState::alloc_boxed(seed)) };
        Self { conn, tx_wire_buf: Vec::new(), local_control_stream_id: NO_ID, local_qpack_encoder_stream_id: NO_ID, local_qpack_decoder_stream_id: NO_ID, ext, finished_contiguous: 0 }
    }
    #[doc = "Returns a shared reference to the underlying [`H3Connection`]."]
    #[inline]
    pub const fn connection(&self) -> &H3Connection {
        &self.conn
    }
    #[doc = "Returns the configured local Control stream ID, if set."]
    #[inline]
    pub const fn local_control_stream_id(&self) -> Option<u64> {
        id_opt(self.local_control_stream_id)
    }
    #[doc = "Returns the configured local QPACK encoder stream ID, if set."]
    #[inline]
    pub const fn local_qpack_encoder_stream_id(&self) -> Option<u64> {
        id_opt(self.local_qpack_encoder_stream_id)
    }
    #[doc = "Returns the configured local QPACK decoder stream ID, if set."]
    #[inline]
    pub const fn local_qpack_decoder_stream_id(&self) -> Option<u64> {
        id_opt(self.local_qpack_decoder_stream_id)
    }
    #[inline(always)]
    fn get_bidi_out_state(&self, sid: u64) -> OutStreamState {
        if let Some(tb) = self.conn.transport_bidi() {
            let st = tb.get_out_state(sid);
            if st.phase() != 0 {
                return st;
            }
        }
        if (sid & 0x03) == 0x00 && (sid >> 2) < (self.finished_contiguous & FINISHED_MASK) {
            OutStreamState::FINISHED
        } else {
            OutStreamState::default()
        }
    }
    #[inline(always)]
    fn contains_bidi_out_state(&self, sid: u64) -> bool {
        ((sid & 0x03) == 0x00 && (sid >> 2) < (self.finished_contiguous & FINISHED_MASK)) || self.conn.transport_bidi().is_some_and(|tb| tb.contains_out_state(sid))
    }
    #[inline(always)]
    fn record_finished_bidi_out(&mut self, sid: u64, cap: usize) {
        if self.conn.has_ext() && self.conn.role() == H3Role::Server {
            self.conn.clear_active_datagram_stream(sid);
        }
        if cap > 0 && (sid & 0x03) == 0x00 {
            let id = sid >> 2;
            let flags = self.finished_contiguous & !FINISHED_MASK;
            let mut fc = self.finished_contiguous & FINISHED_MASK;
            if id < fc {
                return;
            }
            if id == fc && id < FINISHED_MASK {
                fc += 1;
                if let Some(tb) = self.conn.transport_bidi_opt_mut() {
                    tb.advance_finished_below(&mut fc);
                }
                self.finished_contiguous = flags | (fc & FINISHED_MASK);
                return;
            }
            self.conn.transport_bidi_mut().record_finished_clean_out(sid, cap);
        }
    }
    #[inline(always)]
    fn bidi_out_empty(&self) -> bool {
        self.conn.transport_bidi().is_none_or(TransportBidiState::out_queue_is_empty)
    }
    #[inline(always)]
    fn bidi_out_has_queued_fin(&self, sid: u64) -> bool {
        self.conn.transport_bidi().is_some_and(|tb| tb.has_queued_fin(sid))
    }
    #[inline(always)]
    fn bidi_out_contains(&self, sid: u64) -> bool {
        self.conn.transport_bidi().is_some_and(|tb| tb.out_queue_contains(sid))
    }
    #[inline(always)]
    fn bidi_out_len(&self) -> usize {
        self.conn.transport_bidi().map_or(0, TransportBidiState::out_queue_len)
    }
    #[inline(always)]
    fn bidi_in_empty(&self) -> bool {
        self.conn.transport_bidi().is_none_or(TransportBidiState::in_empty)
    }
    #[doc = "Returns the aggregate bytes currently buffered across all inbound and outbound bidirectional streams, partial HTTP/3 capsules, and queued outbound push / WebTransport unidirectional streams."]
    #[inline(always)]
    pub fn buffered_stream_bytes(&self) -> usize {
        let mut total = self.conn.transport_bidi().map_or(0, TransportBidiState::buffered_bytes);
        if self.conn.has_ext() {
            total = total.saturating_add(self.conn.capsule_buffered_bytes());
        }
        if let Some(e) = self.ext.as_deref() {
            total = total.saturating_add(e.out_uni.total_bytes()).saturating_add(e.in_push_bytes).saturating_add(e.wt_buffered_bytes);
        }
        total
    }
    #[doc = "Returns the total number of early/reordered WebTransport uni and bidi streams currently buffered awaiting their parent `CONNECT` session."]
    #[inline]
    pub fn buffered_webtransport_stream_count(&self) -> usize {
        self.ext.as_deref().map_or(0, |e| e.wt_buffered_streams.len())
    }
    #[doc = "Returns the number of early/reordered WebTransport streams currently buffered for `session_id`."]
    #[inline]
    pub fn buffered_webtransport_stream_count_for_session(&self, session_id: u64) -> usize {
        self.ext.as_deref().and_then(|e| e.wt_buffered_by_session.get(session_id)).map_or(0, |q| q.len)
    }
    #[doc = "Returns the number of currently tracked non-critical/pending unidirectional streams."]
    #[inline]
    pub fn tracked_uni_stream_count(&self) -> usize {
        self.conn.ext_uni_stream_count() + self.ext.as_deref().map_or(0, |e| e.unknown_uni_streams.len() + e.pending_uni.len() + e.push_bufs.len())
    }
    #[doc = "Returns `true` if any outbound control, QPACK, bidirectional, push, or WebTransport stream bytes are queued awaiting QUIC flow control."]
    #[inline]
    pub fn has_pending_writes(&self) -> bool {
        !self.bidi_out_empty()
            || (self.local_qpack_decoder_stream_id != NO_ID && self.conn.has_decoder_stream_bytes())
            || self.ext.as_deref().is_some_and(|e| !e.pending_control_out.is_empty() || !e.out_uni.is_empty() || !e.pending_encoder_out.is_empty() || !e.tx_enc_buf.is_empty() || !e.pending_decoder_out.is_empty())
    }
    #[inline]
    fn max_frame_buf(&self) -> usize {
        self.conn.config().max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD)
    }
    #[inline]
    fn max_total_stream_buf(&self) -> usize {
        self.conn.config().max_total_buffered_bytes
    }
    #[inline]
    fn max_qpack_buf(&self) -> usize {
        self.conn.config().qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD).min(self.max_total_stream_buf())
    }
    #[inline]
    fn known_uni_type(&self, sid: u64) -> Option<UniStreamType> {
        let s = Some(sid);
        if self.conn.control_stream_id() == s {
            Some(UniStreamType::Control)
        } else if self.conn.qpack_encoder_stream_id() == s {
            Some(UniStreamType::QpackEncoder)
        } else if self.conn.qpack_decoder_stream_id() == s {
            Some(UniStreamType::QpackDecoder)
        } else if self.conn.push_stream_id(sid).is_some() || self.ext.as_deref().is_some_and(|e| e.has_pending_uni(sid, PendingUniKind::PushId)) {
            Some(UniStreamType::Push)
        } else if self.conn.webtransport_uni_session(sid).is_some() || self.ext.as_deref().is_some_and(|e| e.has_pending_uni(sid, PendingUniKind::WtUni) || e.wt_buffered_streams.get(sid).is_some_and(|b| b.is_uni)) {
            Some(UniStreamType::WebTransport)
        } else if let Some(ty) = self.conn.extension_uni_stream_type(sid) {
            Some(UniStreamType::Unknown(ty))
        } else if self.ext.as_deref().is_some_and(|e| e.unknown_uni_streams.contains(sid)) {
            Some(UniStreamType::Unknown(0))
        } else {
            None
        }
    }
    #[doc = "Returns a snapshot of connection-level HTTP/3 counters and telemetry."]
    #[inline]
    pub fn stats(&self) -> H3ConnectionStats {
        self.conn.stats()
    }
    #[doc = "Attaches or clears an opt-in structured qlog observer on the underlying [`H3Connection`]."]
    #[inline]
    pub fn set_qlog_observer(&mut self, observer: Option<Arc<dyn H3QlogObserver>>) {
        self.conn.set_qlog_observer(observer);
    }
    #[doc = "Returns `true` if a qlog observer is currently attached."]
    #[inline]
    pub fn has_qlog_observer(&self) -> bool {
        self.conn.has_qlog_observer()
    }
    #[doc = "Registers a custom extension unidirectional stream type for inbound and outbound delivery."]
    #[inline]
    pub fn register_extension_uni_stream_type(&mut self, stream_type: u64) -> Result<(), H3Error> {
        self.conn.register_extension_uni_stream_type(stream_type)
    }
    #[doc = "Unregisters a previously registered custom extension unidirectional stream type."]
    #[inline]
    pub fn unregister_extension_uni_stream_type(&mut self, stream_type: u64) -> bool {
        self.conn.unregister_extension_uni_stream_type(stream_type)
    }
    #[doc = "Returns `true` if `stream_type` is currently registered as an extension unidirectional stream type."]
    #[inline]
    pub fn is_extension_uni_stream_type_registered(&self, stream_type: u64) -> bool {
        self.conn.is_extension_uni_stream_type_registered(stream_type)
    }
    #[doc = "Sets the local Control unidirectional stream ID used to send `SETTINGS`, `GOAWAY`, and `PRIORITY_UPDATE`."]
    #[inline]
    pub fn set_local_control_stream(&mut self, stream_id: u64) {
        self.local_control_stream_id = stream_id;
    }
    #[doc = "Returns a mutable reference to the underlying [`H3Connection`]."]
    #[inline]
    pub fn connection_mut(&mut self) -> &mut H3Connection {
        &mut self.conn
    }
    #[doc = "Sets or overrides the RFC 9218 [`H3Priority`] for `stream_id` and reprioritizes any queued outbound bytes in O(1)."]
    #[inline]
    pub fn set_stream_priority(&mut self, stream_id: u64, priority: H3Priority) {
        if stream_id > MAX_VARINT {
            return;
        }
        self.conn.set_stream_priority(stream_id, priority);
    }
    #[doc = "Sets or overrides the RFC 9218 [`H3Priority`] for `stream_id`, reprioritizing queued outbound bytes in O(1) and propagating the priority to `transport`."]
    #[inline]
    pub fn set_stream_priority_with_transport<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, priority: H3Priority) {
        if stream_id > MAX_VARINT {
            return;
        }
        self.conn.set_stream_priority(stream_id, priority);
        let _ = transport.set_stream_priority(stream_id, priority);
    }
    #[doc = "Sets or overrides the RFC 9218 [`H3Priority`] for server `push_id` and reprioritizes any queued outbound push bytes in O(1)."]
    #[inline]
    pub fn set_push_priority(&mut self, push_id: u64, priority: H3Priority) {
        if push_id > MAX_VARINT {
            return;
        }
        self.conn.set_push_priority(push_id, priority);
        if let Some(ext) = self.ext.as_deref_mut()
            && let Some(&sid) = ext.out_push_by_id.get(push_id)
        {
            ext.out_uni.reprioritize(sid, priority);
        }
    }
    #[doc = "Sets or overrides the RFC 9218 [`H3Priority`] for server `push_id`, reprioritizing queued outbound push bytes in O(1) and propagating the priority to `transport` when the push stream is open."]
    #[inline]
    pub fn set_push_priority_with_transport<T: QuicTransport>(&mut self, transport: &mut T, push_id: u64, priority: H3Priority) {
        if push_id > MAX_VARINT {
            return;
        }
        self.conn.set_push_priority(push_id, priority);
        if let Some(ext) = self.ext.as_deref_mut()
            && let Some(&sid) = ext.out_push_by_id.get(push_id)
        {
            ext.out_uni.reprioritize(sid, priority);
            let _ = transport.set_stream_priority(sid, priority);
        }
    }
    #[doc = "Sets the local QPACK encoder unidirectional stream ID used to flush dynamic table instructions."]
    #[inline]
    pub fn set_local_qpack_encoder_stream(&mut self, stream_id: u64) {
        if self.local_qpack_encoder_stream_id != stream_id {
            self.local_qpack_encoder_stream_id = stream_id;
            self.finished_contiguous &= !LOCAL_ENC_OPENED;
            if let Some(e) = self.ext.as_deref_mut() {
                e.pending_encoder_out.clear();
                e.tx_enc_buf.clear();
            }
        }
    }
    #[doc = "Sets the local QPACK decoder unidirectional stream ID used to flush `SectionAck` / `StreamCancellation`."]
    #[inline]
    pub fn set_local_qpack_decoder_stream(&mut self, stream_id: u64) {
        if self.local_qpack_decoder_stream_id != stream_id {
            self.local_qpack_decoder_stream_id = stream_id;
            self.finished_contiguous &= !LOCAL_DEC_OPENED;
            if let Some(e) = self.ext.as_deref_mut() {
                e.pending_decoder_out.clear();
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn purge_wt_out_uni_for_session(&mut self, session_id: u64) {
        if let Some(e) = self.ext.as_deref_mut()
            && !e.out_wt_uni.is_empty()
        {
            self.conn.for_each_wt_session_child(session_id, |cid| {
                if (cid & 0x02) != 0 && e.out_wt_uni.remove(cid).is_some() {
                    e.out_uni.remove(cid);
                }
            });
        }
    }
    #[inline]
    fn clear_bidi_driver_state(&mut self, stream_id: u64) {
        if let Some(tb) = self.conn.transport_bidi_opt_mut() {
            tb.remove_all(stream_id);
        }
        if let Some(e) = self.ext.as_deref_mut() {
            e.pending_wt_bidi.remove(stream_id);
            e.aborted_wt_bidi.remove(stream_id);
            e.take_wt_buffered(stream_id);
        }
    }
    #[doc = "Releases buffered bytes and connection state for a reset bidirectional request stream."]
    #[inline]
    pub fn reset_bidi_stream(&mut self, stream_id: u64) {
        self.clear_bidi_driver_state(stream_id);
        if self.conn.is_webtransport_session(stream_id) {
            self.purge_wt_out_uni_for_session(stream_id);
        }
        self.conn.reset_request_stream(stream_id);
    }
    #[cold]
    #[inline(never)]
    fn ensure_ext(ext: &mut Option<Box<ExtTransportState>>, seed: u64) -> &mut ExtTransportState {
        ext.get_or_insert_with(|| ExtTransportState::alloc_boxed(seed))
    }
    #[cold]
    #[inline(never)]
    fn ext_mut(&mut self) -> &mut ExtTransportState {
        Self::ensure_ext(&mut self.ext, self.conn.hash_seed())
    }
    #[inline]
    fn release_uni_stream(&mut self, sid: u64) {
        if let Some(e) = self.ext.as_deref_mut() {
            e.unknown_uni_streams.remove(sid);
            e.pending_uni.remove(sid);
            e.take_push_buf(sid);
            e.aborted_wt_uni.remove(sid);
            e.take_wt_buffered(sid);
        }
        self.conn.release_uni_stream_state(sid);
    }
    #[inline(always)]
    fn maybe_flush_aborted_wt_children<T: QuicTransport>(&mut self, transport: &mut T) {
        if self.conn.has_aborted_wt_children() {
            self.flush_aborted_wt_children(transport);
        }
    }
    #[cold]
    #[inline(never)]
    fn flush_aborted_wt_children<T: QuicTransport>(&mut self, transport: &mut T) {
        if !self.conn.has_aborted_wt_children() {
            return;
        }
        let (mut aborted, gone, cap) = (Vec::new(), H3ErrorCode::Unknown(WT_SESSION_GONE), self.conn.metadata_cap());
        self.conn.take_aborted_wt_children(&mut aborted);
        for (cid, reset_w, stop_r) in aborted {
            let is_uni = (cid & 0x02) != 0;
            if is_uni {
                if let Some(e) = self.ext.as_deref_mut() {
                    let _ = e.take_pending_uni(cid, PendingUniKind::WtUni);
                    e.out_wt_uni.remove(cid);
                    e.out_uni.remove(cid);
                }
            } else {
                if let Some(tb) = self.conn.transport_bidi_opt_mut() {
                    tb.remove_all(cid);
                }
                if let Some(e) = self.ext.as_deref_mut() {
                    e.pending_wt_bidi.remove(cid);
                }
            }
            if reset_w {
                let _ = transport.reset_stream(cid, gone);
            }
            if stop_r {
                let _ = transport.stop_sending(cid, gone);
                self.record_aborted_wt_stream(is_uni, cid, cap);
            }
        }
    }
    #[inline]
    fn record_aborted_wt_stream(&mut self, is_uni: bool, sid: u64, cap: usize) {
        let e = self.ext_mut();
        let set = if is_uni { &mut e.aborted_wt_uni } else { &mut e.aborted_wt_bidi };
        if set.len() < cap {
            set.insert(sid);
        }
    }
    #[cold]
    #[inline(never)]
    fn reject_wt_buffered_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, is_uni: bool, fin: bool) {
        let code = H3ErrorCode::Unknown(WT_BUFFERED_STREAM_REJECTED);
        if !is_uni {
            let _ = transport.reset_stream(sid, code);
        }
        let _ = transport.stop_sending(sid, code);
        if is_uni {
            self.conn.release_uni_stream_state(sid);
        }
        if !fin {
            let cap = self.conn.metadata_cap();
            self.record_aborted_wt_stream(is_uni, sid, cap);
        }
    }
    #[cold]
    #[inline(never)]
    fn take_wt_buffered_next(&mut self, cur: &mut Option<u64>) -> Option<(u64, BufferedWtStream)> {
        let sid = (*cur)?;
        let entry = self.ext.as_deref_mut().and_then(|e| e.take_wt_buffered(sid))?;
        *cur = entry.link.next;
        Some((sid, entry))
    }
    #[cold]
    #[inline(never)]
    fn reject_buffered_wt_queue<T: QuicTransport>(&mut self, transport: &mut T, mut cur: Option<u64>) {
        while let Some((sid, entry)) = self.take_wt_buffered_next(&mut cur) {
            self.reject_wt_buffered_stream(transport, sid, entry.is_uni, entry.fin);
        }
    }
    #[cold]
    #[inline(never)]
    fn reject_buffered_wt_for_session<T: QuicTransport>(&mut self, transport: &mut T, session_id: u64) {
        let Some(queue) = self.ext.as_deref_mut().and_then(|e| e.wt_buffered_by_session.remove(session_id)) else {
            return;
        };
        self.reject_buffered_wt_queue(transport, queue.list.head());
    }
    #[cold]
    #[inline(never)]
    fn buffer_early_wt_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, session_id: u64, is_uni: bool, payload: &[u8], fin: bool) {
        let cfg = self.conn.config();
        let max_streams = cfg.wt_max_buffered_streams;
        let max_per_session = max_streams.min(usize::from(cfg.wt_max_buffered_streams_per_session));
        let cur_streams = self.buffered_webtransport_stream_count();
        let cur_session_streams = self.buffered_webtransport_stream_count_for_session(session_id);
        let max_frame = self.max_frame_buf();
        let max_total = self.max_total_stream_buf();
        let wt_eligible = self.conn.local_enable_webtransport() && cfg.enable_connect_protocol && !self.conn.is_webtransport_session_closed(session_id) && !self.conn.is_non_wt_request_stream(session_id);
        if !wt_eligible
            || max_streams == 0
            || max_per_session == 0
            || cur_streams >= max_streams
            || cur_session_streams >= max_per_session
            || payload.len() > max_frame
            || self.buffered_stream_bytes().saturating_add(payload.len()) > max_total
        {
            self.reject_wt_buffered_stream(transport, sid, is_uni, fin);
            return;
        }
        let mut buf = CursorBuf::new();
        if !payload.is_empty() {
            buf.extend_from_slice(payload);
        }
        self.ext_mut().insert_wt_buffered(sid, BufferedWtStream { session_id, is_uni, fin, buf, link: IntrusiveLink::EMPTY });
    }
    #[cold]
    #[inline(never)]
    fn drain_buffered_wt_for_session<T: QuicTransport>(&mut self, transport: &mut T, session_id: u64, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection)) -> Result<usize, H3Error> {
        if !self.conn.is_webtransport_session(session_id) {
            return Ok(0);
        }
        let Some(queue) = self.ext.as_deref_mut().and_then(|e| e.wt_buffered_by_session.remove(session_id)) else {
            return Ok(0);
        };
        let mut promoted = 0usize;
        let mut cur = queue.list.head();
        while let Some((sid, entry)) = self.take_wt_buffered_next(&mut cur) {
            let bind_res = if entry.is_uni { self.conn.bind_webtransport_uni_session(sid, session_id) } else { self.conn.bind_webtransport_bidi_session(sid, session_id) };
            if bind_res.is_err() {
                self.reject_wt_buffered_stream(transport, sid, entry.is_uni, entry.fin);
                continue;
            }
            let deliver = if entry.is_uni {
                self.deliver_wt_in_data::<true, T>(transport, sid, session_id, entry.buf.as_slice(), entry.fin, on_event)
            } else {
                self.deliver_wt_in_data::<false, T>(transport, sid, session_id, entry.buf.as_slice(), entry.fin, on_event)
            };
            if let Err(err) = deliver {
                self.reject_buffered_wt_queue(transport, cur);
                return Err(err);
            }
            if entry.is_uni && entry.fin {
                let _ = self.conn.close_uni_stream(sid);
                self.release_uni_stream(sid);
            }
            promoted += 1;
        }
        Ok(promoted)
    }
    #[doc = "Promotes and delivers all buffered early/reordered WebTransport streams for an active `session_id` in arrival order, returning the number of streams promoted."]
    #[inline(always)]
    pub fn drain_buffered_webtransport_streams<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, session_id: u64, mut on_event: F) -> Result<usize, H3Error> {
        self.drain_buffered_wt_for_session(&mut DynTransportRef(transport), session_id, &mut on_event)
    }
    #[cold]
    #[inline(never)]
    fn append_buffered_wt_stream<const IS_UNI: bool, T: QuicTransport>(&mut self, transport: &mut T, sid: u64, data: &[u8], fin: bool, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        let Some((session_id, cur_stream)) = self.ext.as_deref().and_then(|e| e.wt_buffered_streams.get(sid)).map(|b| (b.session_id, b.buf.len())) else {
            return Ok(());
        };
        if self.conn.is_webtransport_session(session_id) {
            self.drain_buffered_wt_for_session(transport, session_id, on_event)?;
            if if IS_UNI { self.conn.webtransport_uni_session(sid).is_some() } else { self.conn.webtransport_bidi_session(sid).is_some() } {
                return self.deliver_wt_in_data::<IS_UNI, T>(transport, sid, session_id, data, fin, on_event);
            }
            return Ok(());
        }
        let over_cap = cur_stream.saturating_add(data.len()) > self.max_frame_buf() || self.buffered_stream_bytes().saturating_add(data.len()) > self.max_total_stream_buf();
        if self.conn.is_webtransport_session_closed(session_id) || over_cap {
            if let Some(entry) = self.ext.as_deref_mut().and_then(|e| e.take_wt_buffered(sid)) {
                self.reject_wt_buffered_stream(transport, sid, IS_UNI, entry.fin || fin);
            }
            return Ok(());
        }
        if let Some(e) = self.ext.as_deref_mut()
            && let Some(entry) = e.wt_buffered_streams.get_mut(sid)
        {
            if !data.is_empty() {
                entry.buf.extend_from_slice(data);
                e.wt_buffered_bytes = e.wt_buffered_bytes.saturating_add(data.len());
            }
            entry.fin |= fin;
        }
        Ok(())
    }
    #[inline]
    fn sync_wt_buffered_for_session<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, session_id: u64, on_event: &mut F) -> Result<(), H3Error> {
        if self.ext.as_deref().is_some_and(|e| e.wt_buffered_by_session.contains_key(session_id)) {
            if self.conn.is_webtransport_session(session_id) {
                self.drain_buffered_wt_for_session(transport, session_id, on_event)?;
            } else if self.conn.is_webtransport_session_closed(session_id) || self.conn.is_non_wt_request_stream(session_id) {
                self.reject_buffered_wt_for_session(transport, session_id);
            }
        }
        Ok(())
    }
    #[doc = "Closes an active WebTransport session locally and resets/stops all of its active child uni/bidi streams with `WT_SESSION_GONE` (`0x170d7b68`) and any buffered early streams with `WT_BUFFERED_STREAM_REJECTED` (`0x3994bd84`)."]
    #[inline(always)]
    pub fn close_webtransport_session<T: QuicTransport>(&mut self, transport: &mut T, session_id: u64) {
        self.close_webtransport_session_dyn(&mut DynTransportRef(transport), session_id);
    }
    #[inline(never)]
    fn close_webtransport_session_dyn(&mut self, transport: &mut DynTransportRef<'_>, session_id: u64) {
        self.conn.close_webtransport_session(session_id);
        self.flush_aborted_wt_children(transport);
        self.reject_buffered_wt_for_session(transport, session_id);
    }
    #[inline]
    fn clear_push_meta(&mut self, sid: u64, push_id: u64) {
        if let Some(e) = self.ext.as_deref_mut() {
            e.out_push_state.remove(sid);
            e.out_push_by_id.remove(push_id);
        }
        self.conn.clear_push_priority(push_id);
        self.conn.clear_push_method(push_id);
        self.conn.clear_request_method(sid);
    }
    #[cold]
    #[inline(never)]
    fn cancel_push_state<T: QuicTransport>(&mut self, transport: &mut T, push_id: u64) {
        if let Some(sid) = self.ext.as_deref_mut().and_then(|e| e.out_push_by_id.remove(push_id)) {
            if let Some(e) = self.ext.as_deref_mut() {
                e.out_uni.remove(sid);
            }
            self.clear_push_meta(sid, push_id);
            let _ = transport.reset_stream(sid, H3ErrorCode::RequestCancelled);
        }
        if let Some(sid) = self.conn.take_cancelled_push_stream() {
            let e = self.ext_mut();
            let _ = e.take_pending_uni(sid, PendingUniKind::PushId);
            e.take_push_buf(sid);
            e.unknown_uni_streams.insert(sid);
            let _ = transport.stop_sending(sid, H3ErrorCode::RequestCancelled);
        }
    }
    #[inline]
    fn check_stream_buf_cap(&self, cur: usize, add: usize) -> Result<(), H3Error> {
        bail_if!(self.buffered_stream_bytes().saturating_add(cur).saturating_add(add) > self.max_total_stream_buf(), H3Error::FrameTooLarge);
        Ok(())
    }
    fn send_uni_slice<T: QuicTransport>(transport: &mut T, sid: u64, data: &[u8]) -> Result<usize, H3Error> {
        let mut sent = 0usize;
        while sent < data.len() {
            match transport.send_uni_stream(sid, &data[sent..]) {
                Ok(0) => break,
                Ok(n) => sent += n.min(data.len() - sent),
                Err(e) => return Err(if transport.is_stream_error(&e) { H3Error::ClosedCriticalStream } else { H3Error::ConnectionClosed }),
            }
        }
        Ok(sent)
    }
    fn flush_uni_queue<T: QuicTransport>(transport: &mut T, sid: u64, queue: &mut CursorBuf) -> Result<usize, H3Error> {
        let sent = Self::send_uni_slice(transport, sid, queue.as_slice())?;
        queue.consume(sent);
        Ok(sent)
    }
    fn send_or_queue_uni<T: QuicTransport>(transport: &mut T, sid: u64, queue: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<usize, H3Error> {
        let total = Self::flush_uni_queue(transport, sid, queue)?;
        if !queue.is_empty() {
            queue.append(data, max_buf)?;
            return Ok(total);
        }
        let sent = Self::send_uni_slice(transport, sid, data)?;
        if sent < data.len() {
            queue.append(&data[sent..], max_buf)?;
        }
        Ok(total + sent)
    }
    #[inline]
    fn on_bidi_stream_stopped<T: QuicTransport>(&mut self, transport: &mut T, sid: u64) {
        if let Some(tb) = self.conn.transport_bidi_opt_mut() {
            tb.remove_out_state(sid);
        }
        self.conn.clear_stream_priority(sid);
        if self.conn.is_webtransport_session(sid) {
            self.purge_wt_out_uni_for_session(sid);
            self.conn.close_webtransport_session(sid);
            self.maybe_flush_aborted_wt_children(transport);
        }
        self.conn.mark_wt_bidi_fin(sid, true);
    }
    #[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
    fn clear_on_close(&mut self) {
        if let Some(tb) = self.conn.transport_bidi_opt_mut() {
            tb.clear();
        }
        self.finished_contiguous &= !FINISHED_MASK;
        self.ext = None;
    }
    #[inline]
    fn data_frames_wire_len(body_len: usize, max_payload: usize) -> Result<usize, H3Error> {
        if body_len == 0 {
            return Ok(0);
        }
        bail_if!(max_payload == 0, H3Error::FrameTooLarge);
        if body_len <= max_payload {
            return 1usize.saturating_add(varint_len(body_len as u64).ok_or(H3Error::FrameTooLarge)?).checked_add(body_len).ok_or(H3Error::FrameTooLarge);
        }
        let (full, rem) = (body_len / max_payload, body_len % max_payload);
        let mut total = full.checked_mul(1usize.saturating_add(varint_len(max_payload as u64).ok_or(H3Error::FrameTooLarge)?).saturating_add(max_payload)).ok_or(H3Error::FrameTooLarge)?;
        if rem > 0 {
            total = total.checked_add(1usize.saturating_add(varint_len(rem as u64).ok_or(H3Error::FrameTooLarge)?).saturating_add(rem)).ok_or(H3Error::FrameTooLarge)?;
        }
        Ok(total)
    }
    #[inline]
    fn split_tracked_send(res: Result<usize, (H3Error, bool)>) -> Result<(usize, Option<H3Error>), H3Error> {
        match res {
            Ok(n) => Ok((n, None)),
            Err((e, true)) => Ok((0, Some(e))),
            Err((e, false)) => Err(e),
        }
    }
    #[inline]
    fn send_parts_tracked<T: QuicTransport, const IS_UNI: bool>(&mut self, transport: &mut T, sid: u64, head: &[u8], tail: &[u8], fin: bool, err0: bool) -> Result<usize, (H3Error, bool)> {
        self.send_parts_inner::<T, IS_UNI>(transport, sid, (head, tail), fin, err0, false)
    }
    #[cold]
    #[inline(never)]
    fn queue_clean_bidi_remainder(&mut self, sid: u64, rem_head: &[u8], rem_tail: &[u8], fin: bool) -> Result<(), H3Error> {
        let (max_q, mut q) = (self.max_total_stream_buf(), CursorBuf::default());
        if !rem_head.is_empty() {
            q.append(rem_head, max_q)?;
        }
        if !rem_tail.is_empty() {
            q.append(rem_tail, max_q)?;
        }
        let prio = self.conn.stream_priority(sid);
        self.conn.transport_bidi_mut().insert_and_enqueue_out(sid, PendingOutEntry { buf: q, fin, ..PendingOutEntry::default() }, prio);
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn handle_clean_bidi_tx_err<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, err: H3Error, sent: usize, cancel_untransmitted: bool, rem: (&[u8], &[u8], bool)) -> (H3Error, bool) {
        if err.is_stream_error() {
            self.on_bidi_stream_stopped(transport, sid);
            if sent == 0 && cancel_untransmitted {
                let _ = self.conn.encoder_mut().apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(sid));
            }
            (err, false)
        } else if sent > 0 {
            (err, self.queue_clean_bidi_remainder(sid, rem.0, rem.1, rem.2).is_ok())
        } else {
            (err, false)
        }
    }
    #[inline(always)]
    fn tx_two_parts<'a, const IS_UNI: bool, T: QuicTransport>(transport: &mut T, sid: u64, (head, tail): (&'a [u8], &'a [u8]), fin: bool) -> (usize, Option<TxPartsRem<'a>>) {
        let mut sent = 0usize;
        for (i, &(part, pfin)) in [(head, fin && tail.is_empty()), (tail, fin)].iter().enumerate() {
            let mut off = 0usize;
            while off < part.len() {
                match if IS_UNI { transport.send_uni_stream_fin(sid, &part[off..], pfin) } else { transport.send_bidi_stream(sid, &part[off..], pfin) } {
                    Ok(0) => return (sent, Some((&part[off..], if i == 0 { tail } else { &[] }, None))),
                    Ok(n) => {
                        let a = n.min(part.len() - off);
                        off += a;
                        sent += a;
                    }
                    Err(e) => return (sent, Some((&part[off..], if i == 0 { tail } else { &[] }, Some(OutStreamQueue::map_tx_err(transport, e))))),
                }
            }
        }
        (sent, None)
    }
    #[inline]
    fn send_parts_clean_bidi<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, (head, tail): (&[u8], &[u8]), fin: bool, cancel_untransmitted: bool, avail: usize) -> Result<usize, (H3Error, bool)> {
        let total_len = head.len().saturating_add(tail.len());
        bail_if!(total_len > avail, (H3Error::FrameTooLarge, false));
        if total_len == 0 {
            if !fin {
                return Ok(0);
            }
            return match transport.send_bidi_fin(sid) {
                Ok(true) => {
                    self.conn.clear_stream_priority(sid);
                    Ok(0)
                }
                Ok(false) => {
                    self.queue_clean_bidi_remainder(sid, &[], &[], true).map_err(|e| (e, false))?;
                    Ok(0)
                }
                Err(e) => {
                    let err = OutStreamQueue::map_tx_err(transport, e);
                    Err(self.handle_clean_bidi_tx_err(transport, sid, err, 0, cancel_untransmitted, (&[], &[], true)))
                }
            };
        }
        let (sent, rem) = Self::tx_two_parts::<false, T>(transport, sid, (head, tail), fin);
        if let Some((rem_h, rem_t, err)) = rem {
            return match err {
                Some(err) => Err(self.handle_clean_bidi_tx_err(transport, sid, err, sent, cancel_untransmitted, (rem_h, rem_t, fin))),
                None => {
                    self.queue_clean_bidi_remainder(sid, rem_h, rem_t, fin).map_err(|e| (e, false))?;
                    Ok(sent)
                }
            };
        }
        if fin {
            self.conn.clear_stream_priority(sid);
        }
        Ok(sent)
    }
    #[inline(never)]
    fn send_parts_inner<T: QuicTransport, const IS_UNI: bool>(&mut self, transport: &mut T, sid: u64, (head, tail): (&[u8], &[u8]), fin: bool, err0: bool, cancel_untransmitted: bool) -> Result<usize, (H3Error, bool)> {
        let (max_q, total_len, mut prior) = (self.max_total_stream_buf(), head.len().saturating_add(tail.len()), 0usize);
        if !IS_UNI && self.bidi_out_empty() && !err0 {
            bail_if!(self.conn.metadata_cap() == 0, (H3Error::MaxConcurrentStreamsExceeded, false));
            let avail = max_q.saturating_sub(self.buffered_stream_bytes());
            return self.send_parts_clean_bidi(transport, sid, (head, tail), fin, cancel_untransmitted, avail);
        }
        let prio = if IS_UNI { self.ext.as_deref().and_then(|e| e.out_push_state.get(sid)).map_or(H3Priority::new(0, false), |pst| self.conn.push_priority(pst.push_id)) } else { self.conn.stream_priority(sid) };
        let existing = if IS_UNI {
            self.ext.as_deref_mut().and_then(|e| e.out_uni.take_entry(sid)).map(|e| (e.buf, e.fin))
        } else {
            self.conn.transport_bidi_opt_mut().and_then(|tb| tb.take_out_queue_entry(sid)).map(|e| (e.buf, e.fin))
        };
        let put_back = |this: &mut Self, buf: CursorBuf, f: bool| {
            if IS_UNI {
                this.ext_mut().out_uni.insert_and_enqueue(sid, PendingOutEntry { buf, fin: f, ..PendingOutEntry::default() }, prio);
            } else {
                this.conn.transport_bidi_mut().insert_and_enqueue_out(sid, PendingOutEntry { buf, fin: f, ..PendingOutEntry::default() }, prio);
            }
        };
        let on_err = |this: &mut Self, tr: &mut T, e: H3Error, unsent: bool| {
            if e.is_stream_error() {
                if IS_UNI {
                    this.release_ext_uni_stream(sid, true);
                } else {
                    this.on_bidi_stream_stopped(tr, sid);
                    if unsent && cancel_untransmitted {
                        let _ = this.conn.encoder_mut().apply_decoder_instruction(QpackDecoderInstruction::StreamCancellation(sid));
                    }
                }
            }
        };
        let try_flush = |this: &mut Self, tr: &mut T, b: &mut CursorBuf, f: &mut bool| -> Result<usize, H3Error> {
            OutStreamQueue::flush_entry::<IS_UNI, T>(tr, sid, b, f).inspect_err(|&e| {
                on_err(this, tr, e, false);
                if !e.is_stream_error() && (!b.is_empty() || *f) {
                    put_back(this, core::mem::take(b), *f);
                }
            })
        };
        if let Some((mut buf, mut efin)) = existing {
            if efin {
                put_back(self, buf, efin);
                return Err((H3Error::FrameUnexpected, false));
            }
            let total = try_flush(self, transport, &mut buf, &mut efin).map_err(|e| (e, false))?;
            if !buf.is_empty() || efin {
                if let Err(e) = self.check_stream_buf_cap(buf.len(), total_len).and_then(|()| {
                    if !head.is_empty() {
                        buf.append(head, max_q)?;
                    }
                    if !tail.is_empty() {
                        buf.append(tail, max_q)?;
                    }
                    Ok(())
                }) {
                    put_back(self, buf, efin);
                    return Err((e, false));
                }
                efin |= fin;
                let n = try_flush(self, transport, &mut buf, &mut efin).map_err(|e| (e, !e.is_stream_error()))?;
                if !buf.is_empty() || efin {
                    put_back(self, buf, efin);
                } else if !IS_UNI && fin {
                    self.conn.clear_stream_priority(sid);
                }
                return Ok(total + n);
            }
            prior = total;
        }
        if total_len == 0 {
            if !fin {
                return Ok(prior);
            }
            return match if IS_UNI { transport.send_uni_fin(sid) } else { transport.send_bidi_fin(sid) } {
                Ok(true) => {
                    if !IS_UNI {
                        self.conn.clear_stream_priority(sid);
                    }
                    Ok(prior)
                }
                Ok(false) => {
                    if !IS_UNI {
                        bail_if!(self.bidi_out_len() >= self.conn.metadata_cap(), (H3Error::MaxConcurrentStreamsExceeded, false));
                    }
                    put_back(self, CursorBuf::default(), true);
                    Ok(prior)
                }
                Err(e) => {
                    let err = OutStreamQueue::map_tx_err(transport, e);
                    on_err(self, transport, err, prior == 0);
                    Err((err, false))
                }
            };
        }
        if !IS_UNI {
            bail_if!(self.bidi_out_len() >= self.conn.metadata_cap(), (H3Error::MaxConcurrentStreamsExceeded, false));
        };
        self.check_stream_buf_cap(0, total_len).map_err(|e| (e, false))?;
        let (sent, rem) = Self::tx_two_parts::<IS_UNI, T>(transport, sid, (head, tail), fin);
        if let Some((rem_h, rem_t, err)) = rem {
            return match err {
                Some(err) => {
                    on_err(self, transport, err, prior == 0 && sent == 0);
                    let mut committed = false;
                    if !err.is_stream_error() && sent > 0 {
                        let mut q = CursorBuf::default();
                        if q.append(rem_h, max_q).is_ok() && (rem_t.is_empty() || q.append(rem_t, max_q).is_ok()) {
                            put_back(self, q, fin);
                            committed = true;
                        }
                    }
                    Err((err, committed))
                }
                None => {
                    bail_if!(!IS_UNI && sent == 0 && prior == 0 && err0, (H3Error::BufferTooSmall, false));
                    let mut q = CursorBuf::default();
                    q.append(rem_h, max_q).map_err(|e| (e, false))?;
                    if !rem_t.is_empty() {
                        q.append(rem_t, max_q).map_err(|e| (e, false))?;
                    }
                    put_back(self, q, fin);
                    Ok(prior + sent)
                }
            };
        }
        if !IS_UNI && fin {
            self.conn.clear_stream_priority(sid);
        }
        Ok(prior + sent)
    }
    #[doc = "Flushes all outbound bytes queued under QUIC flow-control backpressure across Control, QPACK, bidirectional, push, and WebTransport streams."]
    #[inline(always)]
    pub fn flush_pending<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
        self.flush_pending_dyn(&mut DynTransportRef(transport))
    }
    #[inline(never)]
    fn flush_pending_dyn(&mut self, transport: &mut DynTransportRef<'_>) -> Result<usize, H3Error> {
        let res = self.flush_pending_inner(transport);
        if let Err(e) = res
            && e.is_connection_error()
            && e != H3Error::ConnectionClosed
        {
            let _ = transport.close_connection(e.h3_error_code(), &[]);
        }
        res
    }
    fn flush_pending_inner<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
        let mut total = 0usize;
        for (raw_id, is_enc) in [(self.local_control_stream_id, false), (self.local_qpack_encoder_stream_id, true)] {
            if is_enc {
                self.queue_tx_enc_buf();
            }
            if let Some(id) = id_opt(raw_id)
                && let Some(e) = self.ext.as_deref_mut()
            {
                let q = if is_enc { &mut e.pending_encoder_out } else { &mut e.pending_control_out };
                if !q.is_empty() {
                    total += Self::flush_uni_queue(transport, id, q)?;
                }
            }
        }
        if self.local_qpack_decoder_stream_id != NO_ID {
            total += self.flush_decoder_out_inner(transport)?;
        }
        let allow_requeue = (self.finished_contiguous & EXPLICIT_WRITABLE) == 0;
        let bidi_res = if !self.bidi_out_empty()
            && let Some(tb) = self.conn.take_transport_bidi()
        {
            let mut guard = RestoreGuard::new(&mut self.conn, tb, |c, b| c.restore_transport_bidi(b));
            if let (conn, Some(tb)) = guard.parts_mut() {
                flush_all_bidi(tb, transport, conn, allow_requeue)
            } else {
                Ok(0)
            }
        } else {
            Ok(0)
        };
        self.maybe_flush_aborted_wt_children(transport);
        if self.local_qpack_decoder_stream_id != NO_ID && self.conn.has_decoder_stream_bytes() {
            total += self.flush_decoder_out_inner(transport)?;
        }
        let mut first_err = bidi_res.map(|n| total += n).err();
        if self.ext.as_deref().is_some_and(|e| !e.out_uni.is_empty())
            && let Err(e) = self.flush_ext_uni_out_cold(transport).map(|n| total += n)
            && first_err.is_none()
        {
            first_err = Some(e);
        }
        first_err.map_or(Ok(total), Err)
    }
    #[cold]
    #[inline(never)]
    fn release_ext_uni_stream(&mut self, sid: u64, force: bool) {
        self.conn.unregister_wt_out_uni_stream(sid);
        let clear_push = self.ext.as_deref_mut().and_then(|ext| {
            ext.out_wt_uni.remove(sid);
            ext.out_ext_uni.remove(sid);
            ext.out_push_state.get(sid).copied().filter(|pst| force || pst.out.phase() == OUT_PHASE_FINISHED).map(|pst| pst.push_id)
        });
        if let Some(push_id) = clear_push {
            self.clear_push_meta(sid, push_id);
        }
    }
    #[doc = "Marks a flow-control-stalled outbound stream (`stream_id`) as writable in O(1) so subsequent [`Self::flush_pending`] calls flush it without rescanning other stalled streams."]
    #[inline]
    pub fn on_stream_writable(&mut self, stream_id: u64) {
        self.finished_contiguous |= EXPLICIT_WRITABLE;
        if (stream_id & 0x02) == 0 {
            if let Some(tb) = self.conn.transport_bidi_opt_mut() {
                tb.mark_writable(stream_id);
            }
        } else if let Some(ext) = self.ext.as_deref_mut() {
            ext.out_uni.mark_writable(stream_id);
        }
    }
    #[cold]
    #[inline(never)]
    fn flush_ext_uni_out_cold<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
        let allow_requeue = (self.finished_contiguous & EXPLICIT_WRITABLE) == 0;
        let seed = self.conn.hash_seed();
        let q = core::mem::replace(&mut self.ext_mut().out_uni, OutStreamQueue::with_seed(seed));
        let mut guard = RestoreGuard::new(self, q, |drv, q| drv.ext_mut().out_uni = q);
        let (drv, Some(q)) = guard.parts_mut() else {
            return Ok(0);
        };
        flush_prio_queue::<true, T, _, _>(
            q,
            transport,
            drv,
            allow_requeue,
            |drv, sid| {
                if let Some(ext) = drv.ext.as_deref() {
                    if let Some(&sess) = ext.out_wt_uni.get(sid)
                        && !drv.conn.is_webtransport_session(sess)
                    {
                        return None;
                    }
                    if let Some(pst) = ext.out_push_state.get(sid) {
                        return Some(drv.conn.push_priority(pst.push_id));
                    }
                }
                Some(H3Priority::new(0, false))
            },
            |drv, sid| drv.release_ext_uni_stream(sid, false),
            |drv, sid| drv.release_ext_uni_stream(sid, true),
        )
    }
    #[cold]
    #[inline(never)]
    fn flush_decoder_out_inner<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
        let Some(id) = id_opt(self.local_qpack_decoder_stream_id) else { return Ok(0) };
        let total = if let Some(e) = self.ext.as_deref_mut()
            && !e.pending_decoder_out.is_empty()
        {
            Self::flush_uni_queue(transport, id, &mut e.pending_decoder_out)?
        } else {
            0
        };
        if !self.conn.has_decoder_stream_bytes() {
            return Ok(total);
        }
        let max_out = self.conn.max_decoder_buf();
        let queue = &mut Self::ensure_ext(&mut self.ext, self.conn.hash_seed()).pending_decoder_out;
        if (self.finished_contiguous & LOCAL_DEC_OPENED) == 0 {
            let mut hdr = [0u8; 8];
            let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr);
            let _ = UniStreamType::QpackDecoder.encode(&mut sink);
            queue.append(sink.as_slice(), max_out)?;
            self.finished_contiguous |= LOCAL_DEC_OPENED;
            self.conn.note_local_uni_stream_opened(id, 0x03, false);
        }
        let dec_len = self.conn.decoder_stream_out_slice().len();
        if !queue.is_empty() {
            queue.append(self.conn.decoder_stream_out_slice(), max_out)?;
            self.conn.consume_decoder_stream_bytes(usize::MAX);
            self.conn.note_qpack_stream_sent(false, dec_len);
            return Ok(total + Self::flush_uni_queue(transport, id, queue)?);
        }
        let res = Self::send_or_queue_uni(transport, id, queue, self.conn.decoder_stream_out_slice(), max_out);
        if res.is_ok() {
            self.conn.consume_decoder_stream_bytes(usize::MAX);
            self.conn.note_qpack_stream_sent(false, dec_len);
        }
        Ok(total + res?)
    }
    #[inline(always)]
    fn flush_decoder_out<T: QuicTransport>(&mut self, transport: &mut T) -> Result<(), H3Error> {
        if self.local_qpack_decoder_stream_id == NO_ID {
            return Ok(());
        }
        match self.flush_decoder_out_inner(transport) {
            Ok(_) => Ok(()),
            Err(e) => {
                if e == H3Error::ClosedCriticalStream {
                    let _ = transport.close_connection(H3ErrorCode::ClosedCriticalStream, &[]);
                }
                Err(e)
            }
        }
    }
    fn drain_buffered<F: FnMut(&[u8]) -> (usize, Option<H3Error>)>(buf: &mut CursorBuf, data: &[u8], max_buf: usize, mut drain: F) -> Result<(), H3Error> {
        if buf.is_empty() {
            let (pos, err) = drain(data);
            if err.is_none() && pos < data.len() {
                buf.append(&data[pos..], max_buf)?;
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
    fn feed_control_chunk<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, data: &[u8], on_event: &mut F) -> Result<(), H3Error> {
        let max_buf = self.max_frame_buf().min(self.max_total_stream_buf());
        let buf = self.ext.as_deref_mut().map_or_else(CursorBuf::default, |e| core::mem::take(&mut e.control_buf));
        let mut guard = RestoreGuard::new(self, buf, |drv, b| {
            if !b.is_empty() {
                drv.ext_mut().control_buf = b;
            }
        });
        let (drv, Some(buf)) = guard.parts_mut() else {
            return Ok(());
        };
        Self::drain_buffered(buf, data, max_buf, |slice| {
            let mut pos = 0;
            while pos < slice.len() {
                match drv.conn.feed_control_frame(&slice[pos..]) {
                    Ok((ev, n)) => {
                        match ev {
                            H3Event::PriorityUpdate { is_push: false, element_id, .. } => {
                                let prio = drv.conn.stream_priority(element_id);
                                let _ = transport.set_stream_priority(element_id, prio);
                            }
                            H3Event::PriorityUpdate { is_push: true, element_id, .. } => {
                                let prio = drv.conn.push_priority(element_id);
                                if let Some(ext) = drv.ext.as_deref_mut()
                                    && let Some(&sid) = ext.out_push_by_id.get(element_id)
                                {
                                    ext.out_uni.reprioritize(sid, prio);
                                    let _ = transport.set_stream_priority(sid, prio);
                                }
                            }
                            H3Event::CancelPush { push_id } => drv.cancel_push_state(transport, push_id),
                            _ => {}
                        }
                        on_event(ev, &drv.conn);
                        pos += n;
                    }
                    Err(H3Error::Incomplete) => return (pos, None),
                    Err(e) => return (pos, Some(e)),
                }
            }
            (pos, None)
        })
    }
    fn feed_qpack_stream(is_encoder: bool, conn: &mut H3Connection, buf: &mut CursorBuf, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
        Self::drain_buffered(buf, data, max_buf, |s| match if is_encoder { conn.feed_qpack_encoder_stream(s) } else { conn.feed_qpack_decoder_stream(s) } {
            Ok(n) => (n, None),
            Err(e) => (0, Some(e)),
        })
    }
    fn check_uni_limit<T: QuicTransport>(&self, transport: &mut T, sid: u64, is_new: bool) -> Result<(), H3Error> {
        if is_new && self.tracked_uni_stream_count() >= self.conn.config().max_uni_streams {
            let _ = transport.stop_sending(sid, H3ErrorCode::NoError);
            return Err(H3Error::MaxConcurrentStreamsExceeded);
        }
        Ok(())
    }
    fn handle_uni_data<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, sid: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        self.conn.ensure_app_data()?;
        bail_if!(sid > MAX_VARINT, H3Error::IdError);
        if self.ext.as_deref().is_some_and(|e| e.aborted_wt_uni.contains(sid)) {
            if fin && let Some(e) = self.ext.as_deref_mut() {
                e.aborted_wt_uni.remove(sid);
            }
            return Ok(());
        }
        let (ty, pos) = if let Some(ty) = self.known_uni_type(sid) {
            (ty, 0)
        } else {
            let pending = self.ext.as_deref_mut().and_then(|e| e.take_pending_uni(sid, PendingUniKind::Type));
            if pending.is_none() && data.is_empty() {
                return Ok(());
            }
            let (hdr, prev_len, total) = accum_prefix(pending.unwrap_or(([0u8; 8], 0)), data);
            self.conn.check_peer_uni_stream_id(sid)?;
            let (ty, consumed) = match UniStreamType::decode(&hdr[..total]) {
                Ok((ty, consumed)) => {
                    if !ty.is_critical() && (!fin || matches!(ty, UniStreamType::Push | UniStreamType::WebTransport) || matches!(ty, UniStreamType::Unknown(raw) if self.conn.is_extension_uni_stream_type_registered(raw)))
                    {
                        self.check_uni_limit(transport, sid, pending.is_none())?;
                    }
                    (ty, consumed)
                }
                Err(H3Error::Incomplete) if !fin => {
                    self.check_uni_limit(transport, sid, pending.is_none())?;
                    self.ext_mut().set_pending_uni(sid, PendingUniKind::Type, hdr, total as u8);
                    return Ok(());
                }
                Err(H3Error::Incomplete) => return Err(H3Error::FrameError),
                Err(e) => return Err(e),
            };
            match self.conn.open_uni_stream_decoded(sid, ty) {
                Ok(()) => {
                    if !ty.is_critical() {
                        match ty {
                            UniStreamType::Push => {
                                self.ext_mut().set_pending_uni(sid, PendingUniKind::PushId, [0u8; 8], 0);
                            }
                            UniStreamType::WebTransport => {
                                self.ext_mut().set_pending_uni(sid, PendingUniKind::WtUni, [0u8; 8], 0);
                            }
                            UniStreamType::Unknown(raw) if self.conn.extension_uni_stream_type(sid) == Some(raw) => {
                                on_event(H3Event::ExtensionUniStreamOpen { stream_id: sid, stream_type: raw }, &self.conn);
                            }
                            UniStreamType::Unknown(raw) => {
                                if !UniStreamType::is_grease(raw) {
                                    let _ = transport.stop_sending(sid, H3ErrorCode::StreamCreationError);
                                }
                                if !fin {
                                    self.ext_mut().unknown_uni_streams.insert(sid);
                                }
                            }
                            _ if !fin => {
                                self.ext_mut().unknown_uni_streams.insert(sid);
                            }
                            _ => {}
                        }
                    }
                    (ty, consumed.saturating_sub(prev_len))
                }
                Err(e) => {
                    if e == H3Error::StreamCreationError {
                        let _ = transport.stop_sending(sid, H3ErrorCode::StreamCreationError);
                    }
                    return Err(e);
                }
            }
        };
        let rem = &data[pos..];
        match ty {
            UniStreamType::Control if !rem.is_empty() => self.feed_control_chunk(transport, rem, on_event)?,
            UniStreamType::QpackEncoder if !rem.is_empty() => {
                let max_buf = self.max_qpack_buf();
                let ext = Self::ensure_ext(&mut self.ext, self.conn.hash_seed());
                Self::feed_qpack_stream(true, &mut self.conn, &mut ext.qpack_enc_buf, rem, max_buf)?;
                let mut unblocked_ids = core::mem::take(&mut ext.unblocked_buf);
                unblocked_ids.clear();
                {
                    let mut guard = RestoreGuard::new(self, unblocked_ids, |drv, ids| drv.ext_mut().unblocked_buf = ids);
                    if let (drv, Some(unblocked_ids)) = guard.parts_mut() {
                        while let Some((bsid, res)) = drv.conn.poll_unblocked_with_stream() {
                            match res {
                                Ok(ev) => {
                                    on_event(ev, &drv.conn);
                                    if (bsid & 0x03) == 0x03 {
                                        if drv.ext.as_deref().is_some_and(|e| e.push_bufs.contains_key(bsid)) {
                                            unblocked_ids.push(bsid);
                                        } else if drv.conn.push_stream_id(bsid).is_none() {
                                            drv.release_uni_stream(bsid);
                                        }
                                    } else {
                                        let prio = drv.conn.stream_priority(bsid);
                                        if prio != H3Priority::DEFAULT {
                                            drv.sync_transport_stream_priority(transport, bsid, prio);
                                        }
                                        drv.sync_wt_buffered_for_session(transport, bsid, on_event)?;
                                        if drv.conn.transport_bidi().is_some_and(|tb| tb.in_contains(bsid)) {
                                            unblocked_ids.push(bsid);
                                        }
                                    }
                                }
                                Err(e) if e.is_stream_error() => drv.isolate_unblocked_err(transport, bsid, e),
                                Err(e) => return Err(e),
                            }
                        }
                        for &bsid in unblocked_ids.iter() {
                            let r = if (bsid & 0x03) == 0x03 {
                                drv.resume_unblocked_push_stream(bsid, on_event)
                            } else if let Some(st) = drv.conn.transport_bidi_opt_mut().and_then(|tb| tb.remove_in(bsid)) {
                                let pfin = st.pending_fin;
                                drv.drain_bidi_state(bsid, st, &[], pfin, on_event)
                            } else {
                                Ok(())
                            };
                            if let Err(e) = r {
                                if e.is_stream_error() {
                                    drv.isolate_unblocked_err(transport, bsid, e);
                                } else {
                                    return Err(e);
                                }
                            }
                        }
                    }
                }
                self.conn.emit_qpack_insert_count_increment();
            }
            UniStreamType::QpackDecoder if !rem.is_empty() => {
                let max_dec = MAX_QPACK_DECODER_BUF.min(self.max_total_stream_buf());
                let ext = Self::ensure_ext(&mut self.ext, self.conn.hash_seed());
                Self::feed_qpack_stream(false, &mut self.conn, &mut ext.qpack_dec_buf, rem, max_dec)?;
            }
            UniStreamType::Push => self.feed_push_uni_data(transport, sid, rem, fin, on_event)?,
            UniStreamType::WebTransport => self.feed_wt_uni_data(transport, sid, rem, fin, on_event)?,
            UniStreamType::Unknown(_) if (!rem.is_empty() || fin) && self.conn.extension_uni_stream_type(sid).is_some() => {
                let ev = self.conn.feed_extension_uni_stream(sid, rem, fin)?;
                on_event(ev, &self.conn);
            }
            _ => {}
        }
        if fin && !(ty == UniStreamType::Push && self.conn.is_stream_blocked(sid)) && !self.ext.as_deref().is_some_and(|e| e.wt_buffered_streams.contains_key(sid)) {
            self.conn.close_uni_stream(sid)?;
            self.release_uni_stream(sid);
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn resolve_ext_uni_prefix<'a, R>(
        &mut self, sid: u64, rem: &'a [u8], fin: bool, kind: PendingUniKind, bind: impl FnOnce(&mut H3Connection, u64, &[u8]) -> Result<(R, usize), H3Error>,
    ) -> Result<ExtUniPrefix<'a, R>, H3Error> {
        let Some(prev) = self.ext.as_deref_mut().and_then(|e| e.take_pending_uni(sid, kind)) else {
            return Ok(Some((None, rem)));
        };
        let (hdr, prev_len, total) = accum_prefix(prev, rem);
        match bind(&mut self.conn, sid, &hdr[..total]) {
            Ok((val, consumed)) => Ok(Some((Some(val), &rem[consumed.saturating_sub(prev_len)..]))),
            Err(H3Error::Incomplete) if !fin => {
                self.ext_mut().set_pending_uni(sid, kind, hdr, total as u8);
                Ok(None)
            }
            Err(H3Error::Incomplete) => Err(H3Error::FrameError),
            Err(e) => Err(e),
        }
    }
    #[cold]
    #[inline(never)]
    fn drain_push_buf<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, sid: u64, mut pbuf: PushInBuf, rem: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        let max_buf = self.max_frame_buf().min(self.max_total_stream_buf().saturating_sub(self.buffered_stream_bytes()));
        if self.conn.is_stream_blocked(sid) {
            if !rem.is_empty() {
                pbuf.buf.append(rem, max_buf)?;
            }
            pbuf.pending_fin |= fin;
            self.ext_mut().insert_push_buf(sid, pbuf);
            return Ok(());
        }
        let max_payload = self.conn.config().max_frame_payload_size as u64;
        let mut blocked = false;
        let mut rem_data = pbuf.remaining_data;
        Self::drain_buffered(&mut pbuf.buf, rem, max_buf, |slice| {
            let mut pos = 0;
            while pos < slice.len() {
                if rem_data > 0 {
                    let take = ((slice.len() - pos) as u64).min(rem_data) as usize;
                    rem_data -= take as u64;
                    match self.conn.feed_push_data_chunk(sid, &slice[pos..pos + take], fin && (pos + take == slice.len()) && rem_data == 0) {
                        Ok(ev) => {
                            on_event(ev, &self.conn);
                            pos += take;
                            continue;
                        }
                        Err(e) => return (pos, Some(e)),
                    }
                }
                let (hdr, hdr_len) = match H3FrameHeader::decode(&slice[pos..]) {
                    Ok(v) => v,
                    Err(H3Error::Incomplete) => return (pos, None),
                    Err(e) => return (pos, Some(e)),
                };
                if hdr.frame_type == H3FrameType::Data && hdr.length > max_payload {
                    pos += hdr_len;
                    let avail = slice.len() - pos;
                    if avail > 0 {
                        let take = (avail as u64).min(hdr.length) as usize;
                        rem_data = hdr.length - take as u64;
                        match self.conn.feed_push_data_chunk(sid, &slice[pos..pos + take], fin && (pos + take == slice.len()) && rem_data == 0) {
                            Ok(ev) => {
                                on_event(ev, &self.conn);
                                pos += take;
                            }
                            Err(e) => return (pos, Some(e)),
                        }
                    } else {
                        rem_data = hdr.length;
                    }
                    continue;
                }
                if hdr.length > max_payload {
                    return (pos, Some(H3Error::FrameTooLarge));
                }
                match self.conn.feed_push_frame(sid, &slice[pos..], fin) {
                    Ok((ev, n)) => {
                        let is_blk = matches!(ev, H3Event::HeadersBlocked { .. });
                        on_event(ev, &self.conn);
                        pos += n;
                        if is_blk {
                            blocked = true;
                            return (pos, None);
                        }
                    }
                    Err(H3Error::Incomplete) => return (pos, None),
                    Err(e) => return (pos, Some(e)),
                }
            }
            (pos, None)
        })?;
        pbuf.remaining_data = rem_data;
        if blocked {
            pbuf.pending_fin |= fin;
            self.ext_mut().insert_push_buf(sid, pbuf);
            return Ok(());
        }
        if fin {
            bail_if!(!pbuf.buf.is_empty() || pbuf.remaining_data > 0, H3Error::FrameError);
            self.conn.finish_push_stream(sid)?;
        } else if !pbuf.buf.is_empty() || pbuf.remaining_data > 0 {
            self.ext_mut().insert_push_buf(sid, pbuf);
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn resume_unblocked_push_stream<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, sid: u64, on_event: &mut F) -> Result<(), H3Error> {
        let Some(pbuf) = self.ext.as_deref_mut().and_then(|e| e.take_push_buf(sid)) else {
            return Ok(());
        };
        let pfin = pbuf.pending_fin;
        self.drain_push_buf(sid, PushInBuf { buf: pbuf.buf, remaining_data: pbuf.remaining_data, pending_fin: false }, &[], pfin, on_event)?;
        if pfin && !self.conn.is_stream_blocked(sid) {
            self.release_uni_stream(sid);
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn feed_push_uni_data<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, sid: u64, rem: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        let Some((bound, rem)) = self.resolve_ext_uni_prefix(sid, rem, fin, PendingUniKind::PushId, H3Connection::bind_push_stream)? else {
            return Ok(());
        };
        if let Some(pid) = bound
            && self.conn.is_push_cancelled(pid)
        {
            self.conn.release_uni_stream_state(sid);
            if let Some(e) = self.ext.as_deref_mut() {
                e.take_push_buf(sid);
            }
            let _ = transport.stop_sending(sid, H3ErrorCode::RequestCancelled);
            if !fin {
                self.ext_mut().unknown_uni_streams.insert(sid);
            }
            return Ok(());
        }
        let pbuf = self.ext.as_deref_mut().and_then(|e| e.take_push_buf(sid)).unwrap_or_default();
        self.drain_push_buf(sid, pbuf, rem, fin, on_event)
    }
    #[cold]
    #[inline(never)]
    fn record_wt_local_data_or_close<T: QuicTransport>(&mut self, transport: &mut T, session_id: u64, len: usize) -> Result<(), H3Error> {
        if let Err(e) = self.conn.record_wt_local_data(session_id, len) {
            self.isolate_bidi_stream_error(transport, session_id, e);
            return Err(e);
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn deliver_wt_in_data<const IS_UNI: bool, T: QuicTransport>(
        &mut self, transport: &mut T, sid: u64, session_id: u64, payload: &[u8], fin: bool, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection),
    ) -> Result<(), H3Error> {
        if !payload.is_empty() {
            self.record_wt_local_data_or_close(transport, session_id, payload.len())?;
        }
        if !payload.is_empty() || fin {
            let ev = if IS_UNI { H3Event::WebTransportUniData { stream_id: sid, session_id, data: payload, fin } } else { H3Event::WebTransportBidiData { stream_id: sid, session_id, data: payload, fin } };
            on_event(ev, &self.conn);
        }
        if !IS_UNI && fin {
            self.conn.mark_wt_bidi_fin(sid, false);
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn feed_wt_uni_data<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, sid: u64, rem: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        if self.ext.as_deref().is_some_and(|e| e.wt_buffered_streams.contains_key(sid)) {
            return self.append_buffered_wt_stream::<true, T>(transport, sid, rem, fin, on_event);
        }
        if let Some(prev) = self.ext.as_deref_mut().and_then(|e| e.take_pending_uni(sid, PendingUniKind::WtUni)) {
            let (hdr, prev_len, total) = accum_prefix(prev, rem);
            let (session_id, consumed) = match decode_varint(&hdr[..total]) {
                Ok(v) => v,
                Err(H3Error::Incomplete) if !fin => {
                    self.ext_mut().set_pending_uni(sid, PendingUniKind::WtUni, hdr, total as u8);
                    return Ok(());
                }
                Err(H3Error::Incomplete) => return Err(H3Error::FrameError),
                Err(e) => return Err(e),
            };
            bail_if!((session_id & 0x03) != 0 || session_id > MAX_VARINT, H3Error::IdError);
            let tail = &rem[consumed.saturating_sub(prev_len)..];
            if self.conn.is_webtransport_session(session_id) {
                self.conn.bind_webtransport_uni_session(sid, session_id)?;
                return self.deliver_wt_in_data::<true, T>(transport, sid, session_id, tail, fin, on_event);
            }
            self.buffer_early_wt_stream(transport, sid, session_id, true, tail, fin);
            return Ok(());
        }
        let session_id = self.conn.webtransport_uni_session(sid).ok_or(H3Error::IdError)?;
        self.deliver_wt_in_data::<true, T>(transport, sid, session_id, rem, fin, on_event)
    }
    #[inline]
    fn check_bidi_in_admit(&self, sid: u64) -> Result<(), H3Error> {
        let unstarted = self.conn.transport_bidi().map_or(0, TransportBidiState::unstarted_in_count);
        bail_if!(!self.conn.has_active_stream(sid) && self.conn.active_stream_count() + unstarted >= self.conn.config().max_concurrent_streams as usize, H3Error::MaxConcurrentStreamsExceeded);
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn handle_wt_bidi_open_cold<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, data: &[u8], fin: bool, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection)) -> Result<bool, H3Error> {
        let (hdr, prev_len, total) = accum_prefix(self.ext.as_deref_mut().and_then(|e| e.pending_wt_bidi.remove(sid)).unwrap_or(([0u8; 16], 0)), data);
        match crate::varint::decode_varint(&hdr[..total]) {
            Ok((crate::frame::BIDI_STREAM_WEBTRANSPORT, _)) => {}
            Ok(_) => {
                bail_if!((sid & 0x03) == 0x01, H3Error::FrameUnexpected);
                if prev_len > 0 {
                    let existing = self.conn.transport_bidi_opt_mut().and_then(|tb| tb.remove_in(sid));
                    if existing.is_none() {
                        self.check_bidi_in_admit(sid)?;
                    }
                    let mut st = existing.unwrap_or_default();
                    self.check_stream_buf_cap(st.buf.len(), prev_len)?;
                    st.buf.append(&hdr[..prev_len], self.max_frame_buf())?;
                    let active = self.conn.has_active_stream(sid);
                    self.conn.transport_bidi_mut().insert_in(sid, st, active);
                }
                return Ok(false);
            }
            Err(H3Error::Incomplete) => {}
            Err(e) => return Err(e),
        }
        match decode_webtransport_bidi_header(&hdr[..total]) {
            Ok((session_id, consumed)) => {
                bail_if!((session_id & 0x03) != 0 || session_id > MAX_VARINT, H3Error::IdError);
                let rem = &data[consumed.saturating_sub(prev_len)..];
                if self.conn.is_webtransport_session(session_id) {
                    self.conn.bind_webtransport_bidi_session(sid, session_id)?;
                    self.deliver_wt_in_data::<false, T>(transport, sid, session_id, rem, fin, on_event)?;
                } else {
                    self.buffer_early_wt_stream(transport, sid, session_id, false, rem, fin);
                }
                Ok(true)
            }
            Err(H3Error::Incomplete) if !fin => {
                bail_if!(self.ext.as_deref().is_some_and(|e| e.pending_wt_bidi.len() >= self.conn.metadata_cap()), H3Error::MaxConcurrentStreamsExceeded);
                self.ext_mut().pending_wt_bidi.insert(sid, (hdr, total as u8));
                Ok(true)
            }
            Err(H3Error::Incomplete) => Err(H3Error::FrameError),
            Err(e) => Err(e),
        }
    }
    #[inline]
    fn needs_capsule_budget(&self) -> bool {
        self.conn.has_ext() || self.conn.config().enable_connect_protocol || self.conn.local_enable_webtransport()
    }
    #[inline]
    fn capsule_budget(&self) -> usize {
        let bidi_bytes = self.conn.transport_bidi().map_or(0, TransportBidiState::buffered_bytes);
        let non_cap = bidi_bytes.saturating_add(self.ext.as_deref().map_or(0, |e| e.out_uni.total_bytes().saturating_add(e.in_push_bytes).saturating_add(e.wt_buffered_bytes)));
        self.max_total_stream_buf().saturating_sub(non_cap)
    }
    #[inline(always)]
    fn deliver_bidi_data_chunk(conn: &mut H3Connection, sid: u64, chunk: &[u8], is_fin: bool, capsule_budget: usize, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        let (is_ext, is_wt) = conn.ext_connect_capsule_flags(sid);
        let cap_reader = if is_ext { conn.take_capsule_reader(sid) } else { None };
        on_event(conn.feed_request_data_chunk(sid, chunk, is_fin)?, conn);
        if is_ext {
            conn.feed_capsules_inner(sid, (is_wt, is_fin), cap_reader, capsule_budget, chunk, on_event)?;
        }
        Ok(())
    }
    #[inline(never)]
    fn drain_bidi_slice(
        conn: &mut H3Connection, sid: u64, slice: &[u8], fin: bool, remaining_data: &mut u64, capsule_budget: usize, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection),
    ) -> Result<(usize, bool), H3Error> {
        let (max_payload, mut pos) = (conn.config().max_frame_payload_size as u64, 0usize);
        while pos < slice.len() {
            if *remaining_data > 0 {
                let take = ((slice.len() - pos) as u64).min(*remaining_data) as usize;
                *remaining_data -= take as u64;
                Self::deliver_bidi_data_chunk(conn, sid, &slice[pos..pos + take], fin && (pos + take == slice.len()) && *remaining_data == 0, capsule_budget, on_event)?;
                pos += take;
                continue;
            }
            let (hdr, hdr_len) = match H3FrameHeader::decode(&slice[pos..]) {
                Ok(v) => v,
                Err(H3Error::Incomplete) => return Ok((pos, false)),
                Err(e) => return Err(e),
            };
            if hdr.frame_type == H3FrameType::Data {
                pos += hdr_len;
                if hdr.length == 0 {
                    Self::deliver_bidi_data_chunk(conn, sid, &[], fin && pos == slice.len(), capsule_budget, on_event)?;
                } else {
                    let avail = slice.len() - pos;
                    if avail > 0 {
                        let take = (avail as u64).min(hdr.length) as usize;
                        let rem = hdr.length - take as u64;
                        *remaining_data = rem;
                        Self::deliver_bidi_data_chunk(conn, sid, &slice[pos..pos + take], fin && (pos + take == slice.len()) && rem == 0, capsule_budget, on_event)?;
                        pos += take;
                    } else {
                        *remaining_data = hdr.length;
                    }
                }
                continue;
            }
            bail_if!(!matches!(hdr.frame_type, H3FrameType::Headers | H3FrameType::Unknown(_)) && !(hdr.frame_type == H3FrameType::PushPromise && conn.role() == H3Role::Client), H3Error::FrameUnexpected);
            let payload_len = usize::try_from(hdr.length).map_err(|_| H3Error::FrameTooLarge)?;
            bail_if!(payload_len as u64 > max_payload, H3Error::FrameTooLarge);
            let total = hdr_len.checked_add(payload_len).ok_or(H3Error::FrameTooLarge)?;
            if slice.len() - pos < total {
                return Ok((pos, false));
            }
            let ev = conn.feed_request_frame_parsed(sid, hdr.frame_type, &slice[pos + hdr_len..pos + total], fin && pos + total == slice.len())?;
            let blocked = matches!(ev, H3Event::HeadersBlocked { .. });
            on_event(ev, conn);
            pos += total;
            if blocked {
                return Ok((pos, true));
            }
        }
        Ok((pos, false))
    }
    #[inline]
    fn append_bidi_buf(&mut self, sid: u64, buf: &mut CursorBuf, cur: usize, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
        self.check_stream_buf_cap(cur, data.len()).and_then(|()| buf.append(data, max_buf)).inspect_err(|_| self.conn.reset_request_stream(sid))
    }
    #[cold]
    #[inline(never)]
    fn finish_bidi_tail(&mut self, sid: u64, mut st: BidiStreamState, tail: &[u8], fin: bool, blocked: bool) -> Result<bool, H3Error> {
        if !tail.is_empty() {
            let max_buf = self.max_frame_buf();
            self.append_bidi_buf(sid, &mut st.buf, 0, tail, max_buf)?;
        }
        if blocked {
            st.pending_fin = fin;
        } else if !st.buf.is_empty() || st.remaining_data > 0 {
            if fin {
                self.conn.reset_request_stream(sid);
                return Err(H3Error::FrameError);
            }
        } else {
            return Ok(false);
        }
        let active = self.conn.has_active_stream(sid);
        self.conn.transport_bidi_mut().insert_in(sid, st, active);
        Ok(true)
    }
    #[inline(never)]
    fn drain_bidi_state(&mut self, sid: u64, mut st: BidiStreamState, data: &[u8], fin: bool, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        let max_buf = self.max_frame_buf();
        if self.conn.is_stream_blocked(sid) {
            if !data.is_empty() {
                let cur = st.buf.len();
                self.append_bidi_buf(sid, &mut st.buf, cur, data, max_buf)?;
            }
            st.pending_fin |= fin;
            let active = self.conn.has_active_stream(sid);
            self.conn.transport_bidi_mut().insert_in(sid, st, active);
            return Ok(());
        }
        let cap_budget = if self.needs_capsule_budget() { self.capsule_budget() } else { usize::MAX };
        let mut data = data;
        let mut had_data = !data.is_empty() || !st.buf.is_empty();
        if !st.buf.is_empty() && st.remaining_data == 0 && !data.is_empty() && st.buf.len() < 16 && st.buf.as_slice().first().is_some_and(|&b| (b & 0x3f) == 0) {
            let prev_len = st.buf.len();
            let mut hdr_buf = [0u8; 16];
            hdr_buf[..prev_len].copy_from_slice(st.buf.as_slice());
            let take = data.len().min(16 - prev_len);
            hdr_buf[prev_len..prev_len + take].copy_from_slice(&data[..take]);
            if let Ok((hdr, hdr_len)) = H3FrameHeader::decode(&hdr_buf[..prev_len + take])
                && hdr.frame_type == H3FrameType::Data
            {
                st.buf.consume(hdr_len.min(prev_len));
                data = &data[hdr_len.saturating_sub(prev_len)..];
                if hdr.length == 0 {
                    Self::deliver_bidi_data_chunk(&mut self.conn, sid, &[], fin && st.buf.is_empty() && data.is_empty(), cap_budget, on_event).inspect_err(|_| self.conn.reset_request_stream(sid))?;
                } else {
                    let mut rem = hdr.length;
                    if !st.buf.is_empty() {
                        let avail = st.buf.len();
                        let take_buf = (avail as u64).min(rem) as usize;
                        rem -= take_buf as u64;
                        let is_fin = fin && take_buf == avail && data.is_empty() && rem == 0;
                        Self::deliver_bidi_data_chunk(&mut self.conn, sid, &st.buf.as_slice()[..take_buf], is_fin, cap_budget, on_event).inspect_err(|_| self.conn.reset_request_stream(sid))?;
                        st.buf.consume(take_buf);
                    }
                    st.remaining_data = rem;
                }
                had_data = true;
            }
        }
        let use_buf = !st.buf.is_empty();
        if use_buf {
            let cur = st.buf.len();
            self.append_bidi_buf(sid, &mut st.buf, cur, data, max_buf)?;
        }
        let (pos, blocked) =
            Self::drain_bidi_slice(&mut self.conn, sid, if use_buf { st.buf.as_slice() } else { data }, fin, &mut st.remaining_data, cap_budget, on_event).inspect_err(|_| self.conn.reset_request_stream(sid))?;
        let tail = if use_buf {
            st.buf.consume(pos);
            &[][..]
        } else {
            &data[pos..]
        };
        if !self.finish_bidi_tail(sid, st, tail, fin, blocked)? && fin && !had_data {
            let ((is_ext, is_wt), was_active) = (self.conn.ext_connect_capsule_flags(sid), self.conn.has_active_stream(sid));
            let cap_reader = if is_ext { self.conn.take_capsule_reader(sid) } else { None };
            self.conn.finish_request_stream(sid)?;
            if was_active && !self.conn.is_stream_blocked(sid) {
                on_event(H3Event::Data { stream_id: sid, data: &[], fin: true }, &self.conn);
                if is_ext {
                    self.conn.feed_capsules_inner(sid, (is_wt, true), cap_reader, cap_budget, &[], on_event)?;
                }
            }
        }
        Ok(())
    }
    #[inline(always)]
    fn drain_bidi_frames_fast<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, sid: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        if fin && self.conn.try_feed_request_headers_data_fin(sid, data, on_event) {
            return Ok(());
        }
        let mut pos = 0usize;
        while pos < data.len() {
            match self.conn.feed_request_frame_with(sid, &data[pos..], fin, |ev, c| on_event(ev, c)) {
                Ok((blocked, n)) => {
                    pos += n;
                    if blocked {
                        return self.finish_bidi_tail(sid, BidiStreamState::default(), &data[pos..], fin, true).map(|_| ());
                    }
                }
                Err(H3Error::Incomplete) => return self.drain_bidi_unbuffered(sid, &data[pos..], fin, usize::MAX, on_event),
                Err(e) => {
                    self.conn.reset_request_stream(sid);
                    return Err(e);
                }
            }
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn sync_transport_stream_priority<T: QuicTransport>(&self, transport: &mut T, sid: u64, prio: H3Priority) {
        let _ = transport.set_stream_priority(sid, prio);
    }
    #[inline(always)]
    fn handle_bidi_data<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, sid: u64, data: &[u8], fin: bool, on_event: &mut F) -> Result<(), H3Error> {
        bail_if!(sid > MAX_VARINT, H3Error::IdError);
        if self.bidi_in_empty() && self.ext.is_none() && !self.conn.has_ext() && !self.conn.is_stream_blocked(sid) && !data.is_empty() && !self.needs_capsule_budget() {
            if fin && self.conn.try_feed_request_headers_data_fin(sid, data, on_event) {
                return Ok(());
            }
            self.drain_bidi_frames_fast(sid, data, fin, on_event)?;
        } else {
            self.handle_bidi_data_slow(transport, sid, data, fin, on_event)?;
        }
        let prio = self.conn.stream_priority(sid);
        if prio != H3Priority::DEFAULT {
            self.sync_transport_stream_priority(transport, sid, prio);
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn drain_bidi_unbuffered(&mut self, sid: u64, rem: &[u8], fin: bool, cap_budget: usize, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        self.check_bidi_in_admit(sid)?;
        let mut remaining_data = 0u64;
        let (dpos, blocked) = Self::drain_bidi_slice(&mut self.conn, sid, rem, fin, &mut remaining_data, cap_budget, on_event).inspect_err(|_| self.conn.reset_request_stream(sid))?;
        if !blocked && dpos == rem.len() && remaining_data == 0 {
            return Ok(());
        }
        self.finish_bidi_tail(sid, BidiStreamState { remaining_data, ..BidiStreamState::default() }, &rem[dpos..], fin, blocked).map(|_| ())
    }
    #[cold]
    #[inline(never)]
    fn handle_bidi_data_slow<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, data: &[u8], fin: bool, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        if self.bidi_in_empty()
            && !self.ext.as_deref().is_some_and(|e| !e.aborted_wt_bidi.is_empty() || !e.pending_wt_bidi.is_empty() || !e.wt_buffered_streams.is_empty())
            && !self.conn.has_ext()
            && !self.conn.is_stream_blocked(sid)
            && !data.is_empty()
        {
            if !self.needs_capsule_budget() {
                return self.drain_bidi_frames_fast(sid, data, fin, &mut |ev, c| on_event(ev, c));
            }
            if !self.conn.local_enable_webtransport() {
                return self.drain_bidi_unbuffered(sid, data, fin, self.capsule_budget(), on_event);
            }
        }
        if self.ext.as_deref().is_some_and(|e| e.aborted_wt_bidi.contains(sid)) {
            if fin && let Some(e) = self.ext.as_deref_mut() {
                e.aborted_wt_bidi.remove(sid);
            }
            return Ok(());
        }
        if self.ext.as_deref().is_some_and(|e| e.wt_buffered_streams.contains_key(sid)) {
            return self.append_buffered_wt_stream::<false, T>(transport, sid, data, fin, on_event);
        }
        if let Some(session_id) = self.conn.webtransport_bidi_session(sid) {
            return self.deliver_wt_in_data::<false, T>(transport, sid, session_id, data, fin, on_event);
        }
        if (self.ext.as_deref().is_some_and(|e| e.pending_wt_bidi.contains_key(sid))
            || (!self.conn.has_active_stream(sid)
                && !self.conn.transport_bidi().is_some_and(|tb| tb.in_contains(sid))
                && (self.conn.active_webtransport_session_count() > 0 || self.conn.local_enable_webtransport())
                && ((sid & 0x03) == 0x01 || matches!(data.first(), Some(&0x40 | &0x80 | &0xc0)))))
            && self.handle_wt_bidi_open_cold(transport, sid, data, fin, on_event)?
        {
            return Ok(());
        }
        if !self.bidi_in_empty() && !self.conn.is_stream_blocked(sid) {
            let cap_budget = if self.needs_capsule_budget() { self.capsule_budget() } else { usize::MAX };
            let fast_rem = self.conn.transport_bidi_opt_mut().and_then(|tb| tb.get_in_mut(sid)).filter(|st| st.buf.is_empty() && st.remaining_data > 0).map(|st| st.remaining_data);
            if let Some(mut rem) = fast_rem {
                return match Self::drain_bidi_slice(&mut self.conn, sid, data, fin, &mut rem, cap_budget, on_event) {
                    Ok((pos, false)) if pos == data.len() && rem > 0 && !fin => {
                        if let Some(st) = self.conn.transport_bidi_opt_mut().and_then(|tb| tb.get_in_mut(sid)) {
                            st.remaining_data = rem;
                        }
                        Ok(())
                    }
                    Ok((pos, false)) if pos == data.len() && rem == 0 => {
                        if let Some(tb) = self.conn.transport_bidi_opt_mut() {
                            tb.remove_in(sid);
                        }
                        Ok(())
                    }
                    Ok((pos, blocked)) => {
                        if let Some(mut st) = self.conn.transport_bidi_opt_mut().and_then(|tb| tb.remove_in(sid)) {
                            st.remaining_data = rem;
                            self.finish_bidi_tail(sid, st, &data[pos..], fin, blocked)?;
                        }
                        Ok(())
                    }
                    Err(e) => {
                        if let Some(tb) = self.conn.transport_bidi_opt_mut() {
                            tb.remove_in(sid);
                        }
                        self.conn.reset_request_stream(sid);
                        Err(e)
                    }
                };
            }
        }
        let st = match self.conn.transport_bidi_opt_mut().and_then(|tb| tb.remove_in(sid)) {
            Some(st) => st,
            None => {
                self.check_bidi_in_admit(sid)?;
                BidiStreamState::default()
            }
        };
        self.drain_bidi_state(sid, st, data, fin, on_event)
    }
    fn isolate_bidi_stream_error<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, err: H3Error) {
        self.reset_bidi_stream(sid);
        let code = err.h3_error_code();
        let _ = transport.reset_stream(sid, code);
        let _ = transport.stop_sending(sid, code);
    }
    fn isolate_uni_stream_error<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, fin: bool, err: H3Error) {
        self.release_uni_stream(sid);
        let max_uni = self.conn.config().max_uni_streams;
        if !fin && self.ext.as_deref().map_or(0, |e| e.unknown_uni_streams.len()) < max_uni {
            self.ext_mut().unknown_uni_streams.insert(sid);
        }
        let _ = transport.stop_sending(sid, err.h3_error_code());
    }
    fn isolate_unblocked_err<T: QuicTransport>(&mut self, transport: &mut T, bsid: u64, e: H3Error) {
        if (bsid & 0x03) == 0x03 {
            let bfin = self.ext.as_deref().and_then(|ex| ex.push_bufs.get(bsid)).is_some_and(|p| p.pending_fin);
            self.isolate_uni_stream_error(transport, bsid, bfin, e);
        } else {
            self.isolate_bidi_stream_error(transport, bsid, e);
        }
    }
    fn close_non_critical_uni(&mut self, sid: u64) -> Result<(), H3Error> {
        self.conn.close_uni_stream(sid)?;
        if let Some(e) = self.ext.as_deref_mut() {
            e.out_uni.remove(sid);
        }
        self.release_ext_uni_stream(sid, true);
        self.release_uni_stream(sid);
        Ok(())
    }
    #[inline]
    fn is_local_critical_uni(&self, sid: u64) -> bool {
        self.local_control_stream_id == sid || self.local_qpack_encoder_stream_id == sid || self.local_qpack_decoder_stream_id == sid
    }
    #[cold]
    #[inline(never)]
    fn handle_process_event_err(&mut self, transport: &mut DynTransportRef<'_>, err_stream: Option<(u64, bool, bool)>, e: H3Error) -> Result<(), H3Error> {
        if let Some((sid, is_uni, fin)) =
            err_stream.filter(|&(sid, is_uni, _)| e.is_stream_error() && (!is_uni || ![self.conn.control_stream_id(), self.conn.qpack_encoder_stream_id(), self.conn.qpack_decoder_stream_id()].contains(&Some(sid))))
        {
            if is_uni {
                self.isolate_uni_stream_error(transport, sid, fin, e);
            } else {
                self.isolate_bidi_stream_error(transport, sid, e);
                self.maybe_flush_aborted_wt_children(transport);
            }
            self.flush_decoder_out(transport)?;
        } else if e.is_connection_error() && e != H3Error::ConnectionClosed {
            let _ = transport.close_connection(e.h3_error_code(), &[]);
        }
        Err(e)
    }
    #[cold]
    #[inline(never)]
    fn process_event_other_cold(&mut self, transport: &mut DynTransportRef<'_>, event: TransportEvent<'_>, on_event: &mut dyn FnMut(H3Event<'_>, &H3Connection)) -> Result<(), H3Error> {
        let mut err_stream: Option<(u64, bool, bool)> = None;
        let res = match event {
            TransportEvent::UniStreamClosed { stream_id } | TransportEvent::UniStreamReset { stream_id, .. } => self.conn.close_uni_stream(stream_id).map(|()| self.release_uni_stream(stream_id)),
            TransportEvent::UniStreamStopped { stream_id, .. } => {
                if stream_id > MAX_VARINT {
                    Err(H3Error::IdError)
                } else if self.is_local_critical_uni(stream_id) {
                    Err(H3Error::ClosedCriticalStream)
                } else {
                    self.close_non_critical_uni(stream_id)
                }
            }
            TransportEvent::UniStreamData { stream_id, data, fin } => {
                err_stream = Some((stream_id, true, fin));
                self.handle_uni_data(transport, stream_id, data, fin, &mut |ev, c| on_event(ev, c))
            }
            TransportEvent::BidiStreamData { .. } => Ok(()),
            TransportEvent::BidiStreamReset { stream_id, error_code } => {
                bail_if!(stream_id > MAX_VARINT, H3Error::IdError);
                self.clear_bidi_driver_state(stream_id);
                let ev = self.conn.on_stream_reset(stream_id, error_code);
                on_event(ev, &self.conn);
                self.maybe_flush_aborted_wt_children(transport);
                self.reject_buffered_wt_for_session(transport, stream_id);
                return self.flush_decoder_out(transport);
            }
            TransportEvent::BidiStreamStopSending { stream_id, error_code } => {
                bail_if!(stream_id > MAX_VARINT, H3Error::IdError);
                if let Some(tb) = self.conn.transport_bidi_opt_mut() {
                    tb.remove_out(stream_id);
                }
                self.conn.clear_stream_priority(stream_id);
                if self.conn.is_webtransport_session(stream_id) {
                    self.purge_wt_out_uni_for_session(stream_id);
                }
                let ev = self.conn.on_stream_stop_sending(stream_id, error_code);
                on_event(ev, &self.conn);
                self.reject_buffered_wt_for_session(transport, stream_id);
                Ok(())
            }
            TransportEvent::Datagram { data } => self.conn.feed_datagram(data).map(|ev| on_event(ev, &self.conn)),
            TransportEvent::HandshakeAlpn { alpn } => self.conn.lifecycle_mut().on_handshake_alpn(alpn),
            TransportEvent::HandshakeConfirmed => self.conn.lifecycle_mut().confirm_handshake(),
            TransportEvent::AddressValidated => {
                self.conn.lifecycle_mut().validate_address();
                Ok(())
            }
            TransportEvent::ZeroRttPacket { header } => self.conn.lifecycle_mut().on_zero_rtt_packet(&header),
            TransportEvent::ConnectionClose { frame } => {
                self.conn.lifecycle_mut().on_connection_close(&frame);
                Ok(())
            }
            TransportEvent::StatelessReset => {
                self.conn.lifecycle_mut().on_stateless_reset();
                Ok(())
            }
        };
        self.maybe_flush_aborted_wt_children(transport);
        if let Err(e) = res {
            return self.handle_process_event_err(transport, err_stream, e);
        }
        if err_stream.is_some() {
            self.flush_decoder_out(transport)?;
        }
        Ok(())
    }
    #[doc = "Processes a [`TransportEvent`], invoking `on_event` for every decoded [`H3Event`], flushing QPACK decoder instructions, and propagating connection/stream errors."]
    #[inline]
    pub fn process_event<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, transport: &mut T, event: TransportEvent<'_>, mut on_event: F) -> Result<(), H3Error> {
        if let TransportEvent::BidiStreamData { stream_id, data, fin } = event {
            let res = self.handle_bidi_data(transport, stream_id, data, fin, &mut on_event);
            if res.is_ok() && self.ext.is_none() && !self.conn.has_ext() {
                return Ok(());
            }
            let res = res.and_then(|()| self.sync_wt_buffered_for_session(transport, stream_id, &mut on_event));
            self.maybe_flush_aborted_wt_children(transport);
            if let Err(e) = res {
                return self.handle_process_event_err(&mut DynTransportRef(transport), Some((stream_id, false, fin)), e);
            }
            return self.flush_decoder_out(transport);
        }
        self.process_event_other_cold(&mut DynTransportRef(transport), event, &mut on_event)
    }
    #[doc = "Sends `STOP_SENDING` for a non-critical peer unidirectional stream and releases its tracked slot."]
    #[inline(always)]
    pub fn stop_sending_uni_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, code: H3ErrorCode) -> Result<(), H3Error> {
        self.stop_sending_uni_stream_dyn(&mut DynTransportRef(transport), sid, code)
    }
    #[inline(never)]
    fn stop_sending_uni_stream_dyn(&mut self, transport: &mut DynTransportRef<'_>, sid: u64, code: H3ErrorCode) -> Result<(), H3Error> {
        bail_if!(sid > MAX_VARINT, H3Error::IdError);
        self.conn.check_peer_uni_stream_id(sid)?;
        self.conn.close_uni_stream(sid)?;
        self.release_uni_stream(sid);
        transport.stop_sending(sid, code).map_err(|_| H3Error::ConnectionClosed)
    }
    fn send_or_queue_control(&mut self, transport: &mut DynTransportRef<'_>, sid: u64, max_buf: usize) -> Result<usize, H3Error> {
        if let Some(e) = self.ext.as_deref_mut()
            && !e.pending_control_out.is_empty()
        {
            return Self::send_or_queue_uni(transport, sid, &mut e.pending_control_out, &self.tx_wire_buf, max_buf);
        }
        let mut sent = 0usize;
        while sent < self.tx_wire_buf.len() {
            match transport.send_uni_stream(sid, &self.tx_wire_buf[sent..]) {
                Ok(0) => {
                    Self::ensure_ext(&mut self.ext, self.conn.hash_seed()).pending_control_out.append(&self.tx_wire_buf[sent..], max_buf)?;
                    break;
                }
                Ok(n) => sent += n.min(self.tx_wire_buf.len() - sent),
                Err(e) => return Err(if transport.is_stream_error(&e) { H3Error::ClosedCriticalStream } else { H3Error::ConnectionClosed }),
            }
        }
        Ok(sent)
    }
    #[doc = "Opens the local HTTP/3 Control unidirectional stream (`stream_id`) and sends the initial `SETTINGS` frame."]
    #[inline(always)]
    pub fn open_local_control_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64) -> Result<usize, H3Error> {
        self.open_local_control_stream_dyn(&mut DynTransportRef(transport), sid)
    }
    #[inline(never)]
    fn open_local_control_stream_dyn(&mut self, transport: &mut DynTransportRef<'_>, sid: u64) -> Result<usize, H3Error> {
        bail_if!(sid > MAX_VARINT, H3Error::IdError);
        self.tx_wire_buf.clear();
        self.conn.encode_local_control_stream(&mut self.tx_wire_buf)?;
        let settings_payload_len = self.tx_wire_buf.get(1..).and_then(|b| crate::frame::H3FrameHeader::decode(b).ok()).map_or(0, |(h, _)| h.length);
        self.local_control_stream_id = sid;
        self.conn.note_local_uni_stream_opened(sid, 0x00, false);
        self.conn.note_local_settings_sent(sid, settings_payload_len);
        let max_buf = self.max_frame_buf().min(self.max_total_stream_buf());
        self.send_or_queue_control(transport, sid, max_buf)
    }
    fn send_control_frame(&mut self, transport: &mut DynTransportRef<'_>, frame_type: u64, is_extension: bool, encode: impl FnOnce(&mut H3Connection, &mut Vec<u8>) -> Result<usize, H3Error>) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        let ctrl_id = id_opt(self.local_control_stream_id).ok_or(H3Error::IdError)?;
        self.tx_wire_buf.clear();
        let written = encode(&mut self.conn, &mut self.tx_wire_buf)?;
        if is_extension {
            self.conn.note_extension_frame_sent(ctrl_id, frame_type, written);
        } else {
            self.conn.note_control_frame_sent(ctrl_id, frame_type, written as u64);
        }
        let max_buf = self.max_frame_buf().min(self.max_total_stream_buf());
        self.send_or_queue_control(transport, ctrl_id, max_buf)
    }
    #[doc = "Sends a graceful `GOAWAY` frame on the local Control stream, enforcing monotonic IDs."]
    #[inline(always)]
    pub fn send_goaway<T: QuicTransport>(&mut self, transport: &mut T, id: u64) -> Result<usize, H3Error> {
        self.send_control_frame(&mut DynTransportRef(transport), 0x07, false, |c, b| c.encode_goaway(id, b))
    }
    #[doc = "Sends RFC 9114 §5.2 Phase-1 graceful `GOAWAY` on the local Control stream."]
    #[inline(always)]
    pub fn send_graceful_goaway_initial<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
        self.send_control_frame(&mut DynTransportRef(transport), 0x07, false, |c, b| c.encode_graceful_goaway_initial(b))
    }
    #[doc = "Sends RFC 9114 §5.2 Phase-2 graceful `GOAWAY` on the local Control stream."]
    #[inline(always)]
    pub fn send_graceful_goaway_final<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
        self.send_control_frame(&mut DynTransportRef(transport), 0x07, false, |c, b| c.encode_graceful_goaway_final(b))
    }
    #[doc = "Sends an RFC 9218 `PRIORITY_UPDATE` frame on the local Control stream (client role only)."]
    #[inline(always)]
    pub fn send_priority_update<T: QuicTransport>(&mut self, transport: &mut T, is_push: bool, element_id: u64, val: &[u8]) -> Result<usize, H3Error> {
        self.send_control_frame(&mut DynTransportRef(transport), if is_push { 0x0f0701 } else { 0x0f0700 }, false, |c, b| c.encode_priority_update(is_push, element_id, val, b))
    }
    #[doc = "Sends an RFC 9412 `ORIGIN` (`0x0c`) frame on the local Control stream (server role only)."]
    #[inline(always)]
    pub fn send_origin<T: QuicTransport>(&mut self, transport: &mut T, origins: &[&[u8]]) -> Result<usize, H3Error> {
        self.send_control_frame(&mut DynTransportRef(transport), 0x0c, false, |c, b| c.encode_origin(origins, b))
    }
    #[doc = "Sends a `MAX_PUSH_ID` frame on the local Control stream (client role only)."]
    #[inline(always)]
    pub fn send_max_push_id<T: QuicTransport>(&mut self, transport: &mut T, push_id: u64) -> Result<usize, H3Error> {
        self.send_control_frame(&mut DynTransportRef(transport), 0x0d, false, |c, b| c.encode_max_push_id(push_id, b))
    }
    #[doc = "Sends a `CANCEL_PUSH` frame on the local Control stream, enforcing `MAX_PUSH_ID` bounds."]
    #[inline(always)]
    pub fn send_cancel_push<T: QuicTransport>(&mut self, transport: &mut T, push_id: u64) -> Result<usize, H3Error> {
        self.send_cancel_push_dyn(&mut DynTransportRef(transport), push_id)
    }
    #[inline(never)]
    fn send_cancel_push_dyn(&mut self, transport: &mut DynTransportRef<'_>, push_id: u64) -> Result<usize, H3Error> {
        let n = self.send_control_frame(transport, 0x03, false, |c, b| c.encode_cancel_push(push_id, b))?;
        self.cancel_push_state(transport, push_id);
        Ok(n)
    }
    #[doc = "Encodes and sends an opt-in HTTP/3 extension frame on the local Control stream (rejects built-in HTTP/3 and reserved HTTP/2 frame types)."]
    #[inline(always)]
    pub fn send_control_extension_frame<T: QuicTransport>(&mut self, transport: &mut T, frame_type: u64, payload: &[u8]) -> Result<usize, H3Error> {
        self.send_control_frame(&mut DynTransportRef(transport), frame_type, true, |c, b| c.encode_extension_frame(frame_type, payload, b))
    }
    #[inline]
    fn is_wt_bidi_stream(&self, stream_id: u64) -> bool {
        self.conn.has_wt_bidi_stream(stream_id) || self.ext.as_deref().is_some_and(|e| e.pending_wt_bidi.contains_key(stream_id) || e.aborted_wt_bidi.contains(stream_id))
    }
    #[doc = "Encodes and sends an opt-in HTTP/3 extension frame on bidirectional request `stream_id` (rejects built-in HTTP/3, reserved HTTP/2, and WebTransport `0x41` frame types, as well as finished/WebTransport streams, queued FINs, Content-Length mismatches, and metadata/buffer cap violations)."]
    #[inline(always)]
    pub fn send_extension_frame<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, frame_type: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.send_extension_frame_dyn(&mut DynTransportRef(transport), stream_id, frame_type, payload, fin)
    }
    #[inline(never)]
    fn send_extension_frame_dyn(&mut self, transport: &mut DynTransportRef<'_>, stream_id: u64, frame_type: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
        bail_if!(self.is_wt_bidi_stream(stream_id), H3Error::FrameUnexpected);
        let mut st = self.get_bidi_out_state(stream_id);
        let phase = st.phase();
        bail_if!(phase == OUT_PHASE_FINISHED || (fin && phase == OUT_PHASE_INFO), H3Error::FrameUnexpected);
        if fin
            && phase == OUT_PHASE_HEADERS
            && let Some(exp) = st.expected_body()
        {
            bail_if!(st.sent_body != exp, H3Error::ContentLengthMismatch);
        }
        self.check_bidi_out_admit(stream_id, self.bidi_out_empty())?;
        let avail = self.max_total_stream_buf().saturating_sub(self.buffered_stream_bytes());
        self.tx_wire_buf.clear();
        {
            let mut sink = BoundedVecSink::new(&mut self.tx_wire_buf, avail);
            self.conn.encode_extension_frame(frame_type, payload, &mut sink).map_err(|e| if e == H3Error::BufferTooSmall { H3Error::FrameTooLarge } else { e })?;
        }
        let res = self.with_tx_wire(|this, wire| this.send_parts_tracked::<DynTransportRef<'_>, false>(transport, stream_id, wire, &[], fin, false));
        let (sent, send_err) = Self::split_tracked_send(res)?;
        self.conn.note_extension_frame_sent(stream_id, frame_type, payload.len());
        if fin {
            st.set_finished();
            self.commit_out_stream::<false>(stream_id, 0, st);
        } else if phase == 0 {
            self.commit_out_stream::<false>(stream_id, 0, st);
        }
        send_err.map_or(Ok(sent), Err)
    }
    #[inline(always)]
    fn encode_with_qpack_stream<T: QuicTransport, R, F: FnOnce(&mut H3Connection, &mut BoundedVecSink<'_>, Option<&mut Vec<u8>>) -> Result<R, H3Error>>(
        &mut self, transport: &mut T, limit: usize, encode: F,
    ) -> Result<R, H3Error> {
        self.tx_wire_buf.clear();
        if self.local_qpack_encoder_stream_id == NO_ID {
            let mut sink = BoundedVecSink::new(&mut self.tx_wire_buf, limit);
            return encode(&mut self.conn, &mut sink, None).map_err(|e| if e == H3Error::BufferTooSmall { H3Error::FrameTooLarge } else { e });
        }
        self.encode_with_qpack_stream_dyn(transport, limit, encode)
    }
    #[cold]
    #[inline(never)]
    fn encode_with_qpack_stream_dyn<T: QuicTransport, R, F: FnOnce(&mut H3Connection, &mut BoundedVecSink<'_>, Option<&mut Vec<u8>>) -> Result<R, H3Error>>(
        &mut self, transport: &mut T, limit: usize, encode: F,
    ) -> Result<R, H3Error> {
        self.flush_qpack_encoder_stream(transport)?;
        let saved_blocked = if self.local_qpack_encoder_stream_id != NO_ID && self.ext.as_deref().is_some_and(|e| !e.pending_encoder_out.is_empty()) {
            let p = self.conn.encoder().max_blocked_streams();
            self.conn.encoder_mut().set_max_blocked_streams(0);
            Some(p)
        } else {
            None
        };
        let (prev_enc_len, enc_id) = (self.ext.as_deref().map_or(0, |e| e.tx_enc_buf.len()), self.prepare_qpack_encoder_stream());
        let enc_res = {
            let mut sink = BoundedVecSink::new(&mut self.tx_wire_buf, limit);
            let enc_buf = enc_id.map(|_| &mut Self::ensure_ext(&mut self.ext, self.conn.hash_seed()).tx_enc_buf);
            encode(&mut self.conn, &mut sink, enc_buf)
        };
        if let Some(p) = saved_blocked {
            self.conn.encoder_mut().set_max_blocked_streams(p);
        }
        enc_res.map_err(|e| {
            if prev_enc_len == 0
                && (self.finished_contiguous & LOCAL_ENC_OPENED) == 0
                && let Some(ext) = self.ext.as_deref_mut()
                && ext.tx_enc_buf.len() <= 1
            {
                ext.tx_enc_buf.clear();
            };
            if e == H3Error::BufferTooSmall {
                H3Error::FrameTooLarge
            } else {
                e
            }
        })
    }
    #[inline(always)]
    fn with_tx_wire<R>(&mut self, f: impl FnOnce(&mut Self, &[u8]) -> R) -> R {
        let wire = core::mem::take(&mut self.tx_wire_buf);
        let mut guard = RestoreGuard::new(self, wire, |this, w| this.tx_wire_buf = w);
        let (this, wire) = guard.parts_mut();
        f(this, wire.as_deref().map_or(&[], Vec::as_slice))
    }
    #[doc = "Sends an RFC 8470 §5.2 `425 Too Early` response with `fin = true` on `stream_id`."]
    #[inline]
    pub fn send_too_early_response<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64) -> Result<usize, H3Error> {
        self.send_headers(transport, stream_id, &[(b":status", b"425")], true)
    }
    #[doc = "Encodes and sends a server `PUSH_PROMISE` frame on request `stream_id` (server role only)."]
    pub fn send_push_promise<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, push_id: u64, headers: &[(&[u8], &[u8])]) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
        bail_if!(self.get_bidi_out_state(stream_id).phase() == OUT_PHASE_FINISHED || self.is_wt_bidi_stream(stream_id), H3Error::FrameUnexpected);
        self.check_bidi_out_admit(stream_id, self.bidi_out_empty())?;
        let avail = self.max_total_stream_buf().saturating_sub(self.buffered_stream_bytes());
        self.encode_with_qpack_stream(transport, avail, |c, s, e| c.encode_push_promise(stream_id, push_id, headers, s, e))?;
        let res = self.with_tx_wire(|this, wire| this.send_parts_inner::<T, false>(transport, stream_id, (wire, &[]), false, false, true).map_err(|(e, _)| e));
        let sent = match res {
            Ok(n) => n,
            Err(e) => {
                self.queue_tx_enc_buf();
                return Err(e);
            }
        };
        self.flush_qpack_encoder_stream(transport)?;
        Ok(sent)
    }
    #[inline]
    fn check_ext_uni_open(&self, sid: u64) -> Result<(), H3Error> {
        bail_if!(self.is_local_critical_uni(sid), H3Error::IdError);
        let active = if let Some(e) = self.ext.as_deref() {
            bail_if!(e.out_push_state.contains_key(sid) || e.out_wt_uni.contains_key(sid) || e.out_ext_uni.contains_key(sid), H3Error::IdError);
            e.out_push_state.len() + e.out_wt_uni.len() + e.out_ext_uni.len()
        } else {
            0
        };
        bail_if!(active >= self.conn.config().max_uni_streams, H3Error::MaxConcurrentStreamsExceeded);
        Ok(())
    }
    #[inline]
    fn send_hdr_prefix<const IS_UNI: bool, T: QuicTransport>(
        &mut self, transport: &mut T, sid: u64, enc: impl FnOnce(&mut H3Connection, &mut marbhttp_header_secure::SliceSink<'_>) -> Result<usize, H3Error>,
    ) -> Result<usize, (H3Error, bool)> {
        let mut hdr = [0u8; 16];
        let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr);
        enc(&mut self.conn, &mut sink).map_err(|e| (e, false))?;
        self.send_parts_tracked::<T, IS_UNI>(transport, sid, sink.as_slice(), &[], false, false)
    }
    #[doc = "Opens a server-initiated Push unidirectional stream (`uni_stream_id % 4 == 3`), writes its `0x01` + `push_id` header, and registers outbound push framing state."]
    pub fn open_push_stream<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, push_id: u64) -> Result<usize, H3Error> {
        bail_if!(uni_stream_id > MAX_VARINT || (uni_stream_id & 0x03) != 0x03, H3Error::IdError);
        self.check_ext_uni_open(uni_stream_id)?;
        let (sent, send_err) = Self::split_tracked_send(self.send_hdr_prefix::<true, T>(transport, uni_stream_id, |c, s| c.encode_push_stream_header(push_id, s)))?;
        self.conn.register_push_stream_method(uni_stream_id, push_id);
        let ext = self.ext_mut();
        ext.out_push_state.insert(uni_stream_id, OutPushState { push_id, out: OutStreamState::default() });
        ext.out_push_by_id.insert(push_id, uni_stream_id);
        let push_prio = self.conn.push_priority(push_id);
        if push_prio != H3Priority::DEFAULT {
            let _ = transport.set_stream_priority(uni_stream_id, push_prio);
        }
        send_err.map_or(Ok(sent), Err)
    }
    #[inline]
    fn encode_hdr_body_wire<'a, T: QuicTransport, F: FnOnce(&mut H3Connection, &mut BoundedVecSink<'_>, Option<&mut Vec<u8>>) -> Result<CheckedHdrOut, H3Error>>(
        &mut self, transport: &mut T, body: Option<&'a [u8]>, avail: usize, encode: F,
    ) -> Result<EncodedHdrBody<'a>, H3Error> {
        const SMALL_COALESCE_LIMIT: usize = 256;
        let (body_len, max_payload) = (body.map_or(0, <[u8]>::len), self.conn.config().max_frame_payload_size);
        let data_wire_len = Self::data_frames_wire_len(body_len, max_payload)?;
        bail_if!(data_wire_len > avail, H3Error::FrameTooLarge);
        let (_, expected_body, is_info, merged_prio) = self.encode_with_qpack_stream(transport, avail - data_wire_len, encode)?;
        let tail = match body.filter(|p| !p.is_empty()) {
            Some(p) if p.len() <= SMALL_COALESCE_LIMIT && p.len() <= max_payload => {
                let plen = p.len();
                if plen < 64 {
                    self.tx_wire_buf.reserve(2 + plen);
                    self.tx_wire_buf.extend_from_slice(&[0x00, plen as u8]);
                    self.tx_wire_buf.extend_from_slice(p);
                } else {
                    self.tx_wire_buf.reserve(3 + plen);
                    self.tx_wire_buf.extend_from_slice(&[0x00, 0x40 | ((plen >> 8) as u8), (plen & 0xff) as u8]);
                    self.tx_wire_buf.extend_from_slice(p);
                }
                &[]
            }
            Some(p) if p.len() > max_payload => {
                if let Err(e) = self.conn.encode_data(p, &mut self.tx_wire_buf) {
                    self.queue_tx_enc_buf();
                    return Err(e);
                }
                &[]
            }
            Some(p) => {
                if let Err(e) = (H3FrameHeader { frame_type: H3FrameType::Data, length: p.len() as u64 }.encode(&mut self.tx_wire_buf)) {
                    self.queue_tx_enc_buf();
                    return Err(e);
                }
                p
            }
            None => &[],
        };
        Ok((tail, expected_body, is_info, merged_prio))
    }
    #[inline]
    fn send_data_framed<const IS_PUSH: bool, T: QuicTransport>(&mut self, transport: &mut T, sid: u64, payload: &[u8], fin: bool) -> Result<usize, (H3Error, bool)> {
        const SMALL_COALESCE_LIMIT: usize = 256;
        let max_payload = self.conn.config().max_frame_payload_size;
        if payload.is_empty() {
            self.send_parts_tracked::<T, IS_PUSH>(transport, sid, &[], &[], fin, false)
        } else if payload.len() > max_payload {
            bail_if!(Self::data_frames_wire_len(payload.len(), max_payload).map_err(|e| (e, false))? > self.max_total_stream_buf().saturating_sub(self.buffered_stream_bytes()), (H3Error::FrameTooLarge, false));
            self.tx_wire_buf.clear();
            self.conn.encode_data(payload, &mut self.tx_wire_buf).map_err(|e| (e, false))?;
            self.with_tx_wire(|this, wire| this.send_parts_tracked::<T, IS_PUSH>(transport, sid, wire, &[], fin, true))
        } else if payload.len() <= SMALL_COALESCE_LIMIT {
            let mut stack_buf = [0u8; SMALL_COALESCE_LIMIT + 16];
            let mut sink = marbhttp_header_secure::SliceSink::new(&mut stack_buf);
            self.conn.encode_data(payload, &mut sink).map_err(|e| (e, false))?;
            self.send_parts_tracked::<T, IS_PUSH>(transport, sid, sink.as_slice(), &[], fin, true)
        } else {
            let mut hdr = [0u8; 16];
            let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr);
            H3FrameHeader { frame_type: H3FrameType::Data, length: payload.len() as u64 }.encode(&mut sink).map_err(|e| (e, false))?;
            self.send_parts_tracked::<T, IS_PUSH>(transport, sid, sink.as_slice(), payload, fin, true)
        }
    }
    #[inline]
    fn check_out_hdr_phase(st: OutStreamState, is_trailers: bool) -> Result<(), H3Error> {
        let p = st.phase();
        if is_trailers {
            bail_if!(p != OUT_PHASE_HEADERS, H3Error::FrameUnexpected);
            if let Some(exp) = st.expected_body() {
                bail_if!(st.sent_body != exp, H3Error::ContentLengthMismatch);
            }
        } else {
            bail_if!(p == OUT_PHASE_FINISHED || p == OUT_PHASE_HEADERS, H3Error::FrameUnexpected);
        }
        Ok(())
    }
    #[inline]
    fn check_out_data_len(st: OutStreamState, len: usize, fin: bool) -> Result<u64, H3Error> {
        bail_if!(st.phase() != OUT_PHASE_HEADERS, H3Error::FrameUnexpected);
        let next = st.sent_body.checked_add(len as u64).ok_or(H3Error::ContentLengthMismatch)?;
        if let Some(exp) = st.expected_body() {
            bail_if!(next > exp || (fin && next != exp), H3Error::ContentLengthMismatch);
        }
        Ok(next)
    }
    #[inline]
    fn next_out_state(fin: bool, is_trailers: bool, is_info: bool, expected_body: Option<u64>, body: Option<&[u8]>) -> OutStreamState {
        OutStreamState::new(
            if fin || is_trailers {
                OUT_PHASE_FINISHED
            } else if is_info {
                OUT_PHASE_INFO
            } else {
                OUT_PHASE_HEADERS
            },
            if is_trailers || is_info { None } else { expected_body },
            body.map_or(0, <[u8]>::len) as u64,
        )
    }
    #[inline(always)]
    fn begin_out_stream<const IS_PUSH: bool>(&self, sid: u64) -> Result<(OutStreamState, u64), H3Error> {
        self.conn.ensure_app_data()?;
        if IS_PUSH {
            bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
            bail_if!(sid > MAX_VARINT || (sid & 0x03) != 0x03, H3Error::IdError);
            let pst = self.ext.as_deref().and_then(|e| e.out_push_state.get(sid).copied()).ok_or(H3Error::IdError)?;
            Ok((pst.out, pst.push_id))
        } else {
            bail_if!(sid > MAX_VARINT || (sid & 0x03) != 0x00, H3Error::IdError);
            Ok((self.get_bidi_out_state(sid), 0))
        }
    }
    #[inline(always)]
    fn commit_out_stream<const IS_PUSH: bool>(&mut self, sid: u64, push_id: u64, st: OutStreamState) {
        if IS_PUSH {
            if st.phase() == OUT_PHASE_FINISHED && !self.ext.as_deref().is_some_and(|e| e.out_uni.contains(sid)) {
                self.clear_push_meta(sid, push_id);
            } else if let Some(slot) = self.ext_mut().out_push_state.get_mut(sid) {
                slot.out = st;
            }
        } else {
            let cap = self.conn.metadata_cap();
            if st.phase() == OUT_PHASE_FINISHED {
                if let Some(tb) = self.conn.transport_bidi_opt_mut() {
                    tb.remove_out_state(sid);
                }
                self.record_finished_bidi_out(sid, cap);
            } else {
                self.conn.transport_bidi_mut().record_out_state(sid, st, cap);
            }
        }
    }
    #[inline(always)]
    fn check_bidi_out_admit(&self, sid: u64, clean_bidi: bool) -> Result<(), H3Error> {
        if !clean_bidi {
            bail_if!(self.bidi_out_has_queued_fin(sid), H3Error::FrameUnexpected);
            if self.bidi_out_len() >= self.conn.metadata_cap() {
                bail_if!(!self.bidi_out_contains(sid), H3Error::MaxConcurrentStreamsExceeded);
            }
        } else {
            bail_if!(self.conn.metadata_cap() == 0, H3Error::MaxConcurrentStreamsExceeded);
        }
        Ok(())
    }
    #[inline(always)]
    fn commit_sent_body<const IS_PUSH: bool>(&mut self, sid: u64, push_id: u64, mut st: OutStreamState, next_sent: u64, fin: bool) {
        if !IS_PUSH && !fin && self.conn.transport_bidi_opt_mut().is_some_and(|tb| tb.update_sent_body(sid, next_sent)) {
            return;
        }
        st.sent_body = next_sent;
        if fin {
            st.set_finished();
        }
        self.commit_out_stream::<IS_PUSH>(sid, push_id, st);
    }
    #[inline(always)]
    fn try_send_headers_cached_fast<const MERGE_PRIO: bool, T: QuicTransport>(&mut self, transport: &mut T, sid: u64, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) -> Option<Result<usize, H3Error>> {
        if self.conn.has_ext() || !self.bidi_out_empty() {
            return None;
        }
        let body_len = body.map_or(0, <[u8]>::len);
        if body_len > self.conn.config().max_frame_payload_size || body_len > 16_383 {
            return None;
        }
        let avail = if self.ext.is_none() && self.conn.transport_bidi().is_none() {
            if !self.conn.lifecycle().is_one_rtt_open()
                && let Err(e) = self.conn.ensure_app_data()
            {
                return Some(Err(e));
            }
            if (sid & 0xc000_0000_0000_0003) != 0 {
                return Some(Err(H3Error::IdError));
            }
            if (sid >> 2) < (self.finished_contiguous & FINISHED_MASK) || self.conn.metadata_cap() == 0 {
                return None;
            }
            self.max_total_stream_buf()
        } else {
            let (st, _) = match self.begin_out_stream::<false>(sid) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            if st.phase() != 0 || self.conn.metadata_cap() == 0 {
                return None;
            }
            self.max_total_stream_buf().saturating_sub(self.buffered_stream_bytes())
        };
        let data_wire_len = if body_len == 0 {
            0
        } else if body_len < 64 {
            2 + body_len
        } else {
            3 + body_len
        };
        if data_wire_len > avail {
            return None;
        }
        let max_hdr = 256usize.min(avail - data_wire_len);
        if self.tx_wire_buf.len() < max_hdr {
            self.tx_wire_buf.resize(max_hdr, 0);
        }
        let track_prio = self.conn.role() == H3Role::Server && (sid & 0x03) == 0;
        let cap = self.conn.metadata_cap();
        let (hlen, expected_body, is_info) = match self.conn.try_encode_headers_cached_into_slice(sid, headers, (body_len, fin, track_prio, MERGE_PRIO), &mut self.tx_wire_buf[..max_hdr]) {
            Ok(Some(v)) => v,
            Ok(None) => return None,
            Err(e) => return Some(Err(e)),
        };
        let mut total = hlen;
        if let Some(p) = body.filter(|p| !p.is_empty()) {
            let plen = p.len();
            let need = hlen + data_wire_len;
            let wire = &mut self.tx_wire_buf;
            if wire.len() >= need {
                if plen < 64 {
                    (wire[total], wire[total + 1]) = (0x00, plen as u8);
                    total += 2;
                } else {
                    (wire[total], wire[total + 1], wire[total + 2]) = (0x00, 0x40 | ((plen >> 8) as u8), (plen & 0xff) as u8);
                    total += 3;
                }
                marbhttp_header_secure::binary_http::copy_short_inline(&mut wire[total..total + plen], p);
                total += plen;
            } else {
                wire.truncate(hlen);
                wire.reserve(data_wire_len);
                if plen < 64 {
                    wire.extend_from_slice(&[0x00, plen as u8]);
                } else {
                    wire.extend_from_slice(&[0x00, 0x40 | ((plen >> 8) as u8), (plen & 0xff) as u8]);
                }
                wire.extend_from_slice(p);
                total = need;
            }
            self.conn.note_data_sent_fast(plen);
        }
        match transport.send_bidi_stream(sid, &self.tx_wire_buf[..total], fin) {
            Ok(n) if n >= total => {
                if fin {
                    self.conn.clear_stream_priority(sid);
                    self.record_finished_bidi_out(sid, cap);
                } else {
                    self.commit_cached_open_stream(sid, is_info, expected_body, body_len as u64);
                }
                Some(Ok(total))
            }
            res => {
                let next_st = OutStreamState::new(
                    if fin {
                        OUT_PHASE_FINISHED
                    } else if is_info {
                        OUT_PHASE_INFO
                    } else {
                        OUT_PHASE_HEADERS
                    },
                    expected_body,
                    body_len as u64,
                );
                Some(self.finish_send_headers_cached_slow(transport, sid, (total, avail, cap), (fin, next_st), res))
            }
        }
    }
    #[inline(never)]
    fn commit_cached_open_stream(&mut self, sid: u64, is_info: bool, expected_body: Option<u64>, body_len: u64) {
        self.commit_out_stream::<false>(sid, 0, OutStreamState::new(if is_info { OUT_PHASE_INFO } else { OUT_PHASE_HEADERS }, expected_body, body_len));
    }
    #[cold]
    #[inline(never)]
    fn finish_send_headers_cached_slow<T: QuicTransport>(
        &mut self, transport: &mut T, sid: u64, (total, avail, cap): (usize, usize, usize), (fin, next_st): (bool, OutStreamState), res: Result<usize, T::Error>,
    ) -> Result<usize, H3Error> {
        let commit = |this: &mut Self| {
            if fin {
                this.record_finished_bidi_out(sid, cap);
            } else {
                this.commit_out_stream::<false>(sid, 0, next_st);
            }
        };
        match res {
            Ok(0) => {
                self.with_tx_wire(|this, wire| this.queue_clean_bidi_remainder(sid, &wire[..total], &[], fin))?;
                commit(self);
                Ok(0)
            }
            Ok(n) => {
                let (sent, send_err) = self.with_tx_wire(|this, wire| match this.send_parts_clean_bidi(transport, sid, (&wire[n..total], &[]), fin, false, avail - n) {
                    Ok(m) => (n + m, None),
                    Err((e, _)) => (n, Some(e)),
                });
                commit(self);
                send_err.map_or(Ok(sent), Err)
            }
            Err(e) => {
                let err = OutStreamQueue::map_tx_err(transport, e);
                let (e, committed) = self.with_tx_wire(|this, wire| this.handle_clean_bidi_tx_err(transport, sid, err, 0, fin, (&wire[..total], &[], fin)));
                if committed {
                    commit(self);
                }
                Err(e)
            }
        }
    }
    #[inline]
    fn send_headers_common<const IS_PUSH: bool, const MERGE_PRIO: bool, T: QuicTransport, F: FnOnce(&mut H3Connection, &mut BoundedVecSink<'_>, Option<&mut Vec<u8>>) -> Result<CheckedHdrOut, H3Error>>(
        &mut self, transport: &mut T, sid: u64, body: Option<&[u8]>, flags: (bool, bool), override_prio: Option<H3Priority>, encode: F,
    ) -> Result<usize, H3Error> {
        let mut encode = Some(encode);
        self.send_headers_common_dyn::<IS_PUSH, MERGE_PRIO>(&mut DynTransportRef(transport), sid, body, flags, override_prio, &mut |c, w, e| encode.take().map_or(Err(H3Error::FrameUnexpected), |f| f(c, w, e)))
    }
    #[inline(never)]
    fn send_headers_common_dyn<const IS_PUSH: bool, const MERGE_PRIO: bool>(
        &mut self, transport: &mut DynTransportRef<'_>, sid: u64, body: Option<&[u8]>, (fin, is_trailers): (bool, bool), override_prio: Option<H3Priority>, encode: SendHdrEncodeFn<'_>,
    ) -> Result<usize, H3Error> {
        let (st, push_id) = self.begin_out_stream::<IS_PUSH>(sid)?;
        Self::check_out_hdr_phase(st, is_trailers)?;
        let clean_bidi = !IS_PUSH && self.bidi_out_empty();
        if !IS_PUSH {
            self.check_bidi_out_admit(sid, clean_bidi)?;
        }
        let avail = self.max_total_stream_buf().saturating_sub(self.buffered_stream_bytes());
        let (tail, expected_body, is_info, merged_prio) = self.encode_hdr_body_wire(transport, body, avail, encode)?;
        if let Some(p) = body.filter(|p| !p.is_empty()) {
            self.conn.note_data_sent(sid, p.len());
        }
        let new_prio = override_prio.or(if MERGE_PRIO { merged_prio } else { None });
        let prev_prio = if !IS_PUSH && new_prio.is_some() { Some(self.conn.stream_priority(sid)) } else { None };
        if let Some(p) = new_prio {
            self.set_stream_priority(sid, p);
            let _ = transport.set_stream_priority(sid, p);
        }
        let res = self.with_tx_wire(|this, wire| {
            if clean_bidi && st.phase() == 0 {
                this.send_parts_clean_bidi(transport, sid, (wire, tail), fin, true, avail)
            } else {
                this.send_parts_inner::<DynTransportRef<'_>, IS_PUSH>(transport, sid, (wire, tail), fin, false, !IS_PUSH && st.phase() == 0)
            }
        });
        let (sent, send_err) = match res {
            Ok(n) => (n, None),
            Err((e, true)) => {
                self.queue_tx_enc_buf();
                (0, Some(e))
            }
            Err((e, false)) => {
                if !IS_PUSH
                    && !e.is_stream_error()
                    && let Some(prev) = prev_prio
                {
                    if prev == H3Priority::DEFAULT {
                        self.conn.clear_stream_priority(sid);
                    } else {
                        self.set_stream_priority(sid, prev);
                    }
                    let _ = transport.set_stream_priority(sid, prev);
                }
                self.queue_tx_enc_buf();
                return Err(e);
            }
        };
        self.commit_out_stream::<IS_PUSH>(sid, push_id, Self::next_out_state(fin, is_trailers, is_info, expected_body, body));
        if !IS_PUSH && self.conn.is_webtransport_session_closed(sid) {
            self.reject_buffered_wt_for_session(transport, sid);
        }
        if let Some(e) = send_err {
            return Err(e);
        }
        if self.local_qpack_encoder_stream_id != NO_ID {
            self.flush_qpack_encoder_stream(transport)?;
        }
        Ok(sent)
    }
    #[inline]
    fn commit_sent_body_result<const IS_PUSH: bool>(&mut self, sid: u64, push_id: u64, st: OutStreamState, next_sent: u64, fin: bool, res: Result<usize, (H3Error, bool)>) -> Result<usize, (H3Error, bool)> {
        if matches!(res, Ok(_) | Err((_, true))) {
            self.commit_sent_body::<IS_PUSH>(sid, push_id, st, next_sent, fin);
        }
        res
    }
    #[inline]
    fn send_data_common_tracked<const IS_PUSH: bool, T: QuicTransport>(&mut self, transport: &mut T, sid: u64, payload: &[u8], fin: bool) -> Result<usize, (H3Error, bool)> {
        let (st, push_id) = self.begin_out_stream::<IS_PUSH>(sid).map_err(|e| (e, false))?;
        let next_sent = Self::check_out_data_len(st, payload.len(), fin).map_err(|e| (e, false))?;
        let res = self.send_data_framed::<IS_PUSH, T>(transport, sid, payload, fin);
        if matches!(res, Ok(_) | Err((_, true))) && !payload.is_empty() {
            self.conn.note_data_sent(sid, payload.len());
        }
        self.commit_sent_body_result::<IS_PUSH>(sid, push_id, st, next_sent, fin, res)
    }
    #[inline]
    fn send_data_common<const IS_PUSH: bool, T: QuicTransport>(&mut self, transport: &mut T, sid: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.send_data_common_tracked::<IS_PUSH, T>(transport, sid, payload, fin).map_err(|(e, _)| e)
    }
    #[doc = "Sends a streaming `DATA` frame chunk (auto-chunked to `max_frame_payload_size`) on opened push stream `uni_stream_id`, optionally terminating with `FIN` (server role only)."]
    #[inline(always)]
    pub fn send_push_data<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.send_data_common::<true, DynTransportRef<'_>>(&mut DynTransportRef(transport), uni_stream_id, payload, fin)
    }
    fn open_webtransport_stream_common<const IS_UNI: bool>(&mut self, transport: &mut DynTransportRef<'_>, stream_id: u64, session_id: u64) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        let expected_bits = (u64::from(IS_UNI) << 1) | u64::from(self.conn.role() == H3Role::Server);
        bail_if!(
            stream_id > MAX_VARINT || session_id > MAX_VARINT || (stream_id & 0x03) != expected_bits || !self.conn.is_webtransport_session(session_id) || (!IS_UNI && self.contains_bidi_out_state(stream_id)),
            H3Error::IdError
        );
        let metric = if IS_UNI {
            self.check_ext_uni_open(stream_id)?;
            WtFcMetric::Uni
        } else {
            self.conn.can_register_wt_bidi_stream(stream_id)?;
            WtFcMetric::Bidi
        };
        self.conn.check_wt_peer_fc(session_id, metric, 1)?;
        let (sent, send_err) = Self::split_tracked_send(self.send_hdr_prefix::<IS_UNI, DynTransportRef<'_>>(transport, stream_id, |_, s| {
            if IS_UNI {
                encode_webtransport_uni_header(session_id, s)
            } else {
                encode_webtransport_bidi_header(session_id, s)
            }
        }))?;
        self.conn.record_wt_peer_fc(session_id, metric, 1);
        if IS_UNI {
            self.ext_mut().out_wt_uni.insert(stream_id, session_id);
            self.conn.register_wt_out_uni_stream(stream_id, session_id);
        } else {
            self.conn.register_wt_bidi_stream(stream_id, session_id);
        }
        send_err.map_or(Ok(sent), Err)
    }
    fn send_webtransport_data_common<const IS_UNI: bool>(&mut self, transport: &mut DynTransportRef<'_>, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        bail_if!(stream_id > MAX_VARINT, H3Error::IdError);
        let session_id = if IS_UNI { self.ext.as_deref().and_then(|e| e.out_wt_uni.get(stream_id).copied()) } else { self.conn.webtransport_bidi_outbound_session(stream_id) }.ok_or(H3Error::IdError)?;
        bail_if!(!self.conn.is_webtransport_session(session_id) || (!IS_UNI && self.bidi_out_has_queued_fin(stream_id)), H3Error::IdError);
        if !data.is_empty() {
            self.conn.check_wt_peer_fc(session_id, WtFcMetric::Data, data.len() as u64)?;
        }
        let (sent, send_err) = Self::split_tracked_send(self.send_parts_tracked::<DynTransportRef<'_>, IS_UNI>(transport, stream_id, data, &[], fin, false))?;
        if !data.is_empty() {
            self.conn.record_wt_peer_fc(session_id, WtFcMetric::Data, data.len() as u64);
        }
        if fin {
            if IS_UNI && !self.ext.as_deref().is_some_and(|e| e.out_uni.contains(stream_id)) {
                self.ext_mut().out_wt_uni.remove(stream_id);
                self.conn.unregister_wt_out_uni_stream(stream_id);
            } else if !IS_UNI && !self.bidi_out_has_queued_fin(stream_id) {
                self.conn.mark_wt_bidi_fin(stream_id, true);
            }
        }
        send_err.map_or(Ok(sent), Err)
    }
    #[doc = "Opens an outbound WebTransport unidirectional stream (`0x54` + `session_id`) for an active WebTransport session."]
    #[inline(always)]
    pub fn open_webtransport_uni_stream<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, session_id: u64) -> Result<usize, H3Error> {
        self.open_webtransport_stream_common::<true>(&mut DynTransportRef(transport), uni_stream_id, session_id)
    }
    #[doc = "Writes payload bytes (and optional `FIN`) to an opened outbound WebTransport unidirectional stream."]
    #[inline(always)]
    pub fn send_webtransport_uni_data<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, data: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.send_webtransport_data_common::<true>(&mut DynTransportRef(transport), uni_stream_id, data, fin)
    }
    #[doc = "Opens an outbound WebTransport bidirectional stream (`0x41` + `session_id`) for an active WebTransport session."]
    #[inline(always)]
    pub fn open_webtransport_bidi_stream<T: QuicTransport>(&mut self, transport: &mut T, bidi_stream_id: u64, session_id: u64) -> Result<usize, H3Error> {
        self.open_webtransport_stream_common::<false>(&mut DynTransportRef(transport), bidi_stream_id, session_id)
    }
    #[doc = "Writes payload bytes (and optional `FIN`) to a locally opened or peer-opened WebTransport bidirectional stream."]
    #[inline(always)]
    pub fn send_webtransport_bidi_data<T: QuicTransport>(&mut self, transport: &mut T, bidi_stream_id: u64, data: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.send_webtransport_data_common::<false>(&mut DynTransportRef(transport), bidi_stream_id, data, fin)
    }
    #[doc = "Opens an outbound custom extension unidirectional stream with the registered `stream_type` VarInt prefix."]
    #[inline(always)]
    pub fn open_extension_uni_stream<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, stream_type: u64) -> Result<usize, H3Error> {
        self.open_extension_uni_stream_dyn(&mut DynTransportRef(transport), uni_stream_id, stream_type)
    }
    #[inline(never)]
    fn open_extension_uni_stream_dyn(&mut self, transport: &mut DynTransportRef<'_>, uni_stream_id: u64, stream_type: u64) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        let expected_bits = 0x02 | u64::from(self.conn.role() == H3Role::Server);
        bail_if!(uni_stream_id > MAX_VARINT || (uni_stream_id & 0x03) != expected_bits, H3Error::IdError);
        self.check_ext_uni_open(uni_stream_id)?;
        let (sent, send_err) = Self::split_tracked_send(self.send_hdr_prefix::<true, DynTransportRef<'_>>(transport, uni_stream_id, |c, s| c.encode_extension_uni_stream_header(stream_type, s)))?;
        self.ext_mut().out_ext_uni.insert(uni_stream_id, stream_type);
        self.conn.note_local_uni_stream_opened(uni_stream_id, stream_type, true);
        send_err.map_or(Ok(sent), Err)
    }
    #[doc = "Writes payload bytes (and optional `FIN`) to an opened outbound custom extension unidirectional stream."]
    #[inline(always)]
    pub fn send_extension_uni_data<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64, data: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.send_extension_uni_data_dyn(&mut DynTransportRef(transport), uni_stream_id, data, fin)
    }
    #[inline(never)]
    fn send_extension_uni_data_dyn(&mut self, transport: &mut DynTransportRef<'_>, uni_stream_id: u64, data: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        bail_if!(uni_stream_id > MAX_VARINT, H3Error::IdError);
        bail_if!(!self.ext.as_deref().is_some_and(|e| e.out_ext_uni.contains_key(uni_stream_id)), H3Error::IdError);
        let (sent, send_err) = Self::split_tracked_send(self.send_parts_tracked::<DynTransportRef<'_>, true>(transport, uni_stream_id, data, &[], fin, false))?;
        if fin && !self.ext.as_deref().is_some_and(|e| e.out_uni.contains(uni_stream_id)) {
            self.ext_mut().out_ext_uni.remove(uni_stream_id);
        }
        send_err.map_or(Ok(sent), Err)
    }
    #[doc = "Sends `FIN` on an opened outbound custom extension unidirectional stream."]
    #[inline(always)]
    pub fn finish_extension_uni_stream<T: QuicTransport>(&mut self, transport: &mut T, uni_stream_id: u64) -> Result<usize, H3Error> {
        self.send_extension_uni_data_dyn(&mut DynTransportRef(transport), uni_stream_id, &[], true)
    }
    #[doc = "Encodes an RFC 9297 [`Capsule`] into an HTTP/3 `DATA` frame and sends it on an active Extended CONNECT bidirectional stream."]
    #[inline(always)]
    pub fn send_capsule<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, capsule: &Capsule<'_>, fin: bool) -> Result<usize, H3Error> {
        self.send_capsule_dyn(&mut DynTransportRef(transport), stream_id, capsule, fin)
    }
    #[inline(never)]
    fn send_capsule_dyn(&mut self, transport: &mut DynTransportRef<'_>, stream_id: u64, capsule: &Capsule<'_>, fin: bool) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        bail_if!(stream_id > MAX_VARINT || (stream_id & 0x03) != 0x00, H3Error::IdError);
        bail_if!(!self.conn.is_connect_stream(stream_id), H3Error::FrameUnexpected);
        bail_if!(
            self.conn.is_webtransport_session(stream_id)
                && matches!(*capsule, Capsule::Unknown { capsule_type: crate::frame::CAPSULE_TYPE_WT_MAX_STREAM_DATA_H2 | crate::frame::CAPSULE_TYPE_WT_STREAM_DATA_BLOCKED_H2, .. }),
            H3Error::CapsuleError
        );
        let mut varint_buf = [0u8; 8];
        let (ty, prefix_len, payload) = capsule_wire_parts(capsule, &mut varint_buf)?;
        let cap_val_len = prefix_len.checked_add(payload.len()).ok_or(H3Error::VarIntOverflow)?;
        let cap_wire_len =
            varint_len(ty).ok_or(H3Error::VarIntOverflow)?.checked_add(varint_len(cap_val_len as u64).ok_or(H3Error::VarIntOverflow)?).and_then(|v| v.checked_add(cap_val_len)).ok_or(H3Error::FrameTooLarge)?;
        let res = if cap_wire_len <= self.conn.config().max_frame_payload_size {
            let (st, _) = self.begin_out_stream::<false>(stream_id)?;
            let next_sent = Self::check_out_data_len(st, cap_wire_len, fin)?;
            let mut hdr = [0u8; 40];
            let mut sink = marbhttp_header_secure::SliceSink::new(&mut hdr);
            H3FrameHeader { frame_type: H3FrameType::Data, length: cap_wire_len as u64 }.encode(&mut sink)?;
            encode_varint_vec(ty, &mut sink)?;
            encode_varint_vec(cap_val_len as u64, &mut sink)?;
            if prefix_len > 0 {
                marbhttp_header_secure::ByteSink::try_extend_from_slice(&mut sink, &varint_buf[..prefix_len]).map_err(|_| H3Error::BufferTooSmall)?;
            }
            let r = self.send_parts_tracked::<DynTransportRef<'_>, false>(transport, stream_id, sink.as_slice(), payload, fin, true);
            self.commit_sent_body_result::<false>(stream_id, 0, st, next_sent, fin, r)
        } else {
            let mut buf = core::mem::take(&mut self.tx_wire_buf);
            buf.clear();
            let mut guard = RestoreGuard::new(self, buf, |this, b| {
                if b.capacity() >= this.tx_wire_buf.capacity() {
                    this.tx_wire_buf = b;
                }
            });
            let (this, Some(buf)) = guard.parts_mut() else {
                return Err(H3Error::BufferTooSmall);
            };
            let limit = this.max_total_stream_buf().saturating_sub(this.buffered_stream_bytes());
            let enc = encode_capsule(capsule, &mut BoundedVecSink::new(buf, limit)).map_err(|e| (if e == H3Error::BufferTooSmall { H3Error::FrameTooLarge } else { e }, false));
            enc.and_then(|_| this.send_data_common_tracked::<false, DynTransportRef<'_>>(transport, stream_id, buf, fin))
        };
        if matches!(res, Ok(_) | Err((_, true))) {
            match *capsule {
                Capsule::DrainWebTransportSession => self.conn.drain_webtransport_session(stream_id),
                Capsule::CloseWebTransportSession { .. } => {
                    self.conn.close_webtransport_session(stream_id);
                    self.maybe_flush_aborted_wt_children(transport);
                }
                Capsule::WtMaxData { max_data } => self.conn.update_wt_local_max(stream_id, WtFcMetric::Data, max_data),
                Capsule::WtMaxStreamsBidi { max_streams } => self.conn.update_wt_local_max(stream_id, WtFcMetric::Bidi, max_streams),
                Capsule::WtMaxStreamsUni { max_streams } => self.conn.update_wt_local_max(stream_id, WtFcMetric::Uni, max_streams),
                _ => {}
            }
        }
        res.map_err(|(e, _)| e)
    }
    #[doc = "Returns the maximum HTTP/3 datagram payload size in bytes currently writable on `transport` for client-initiated bidirectional `stream_id`, accounting for the Quarter Stream ID VarInt overhead (or `None` if datagrams are disabled, `stream_id` is invalid, or `transport` reports no MTU limit)."]
    #[inline]
    pub fn max_datagram_payload_size<T: QuicTransport>(&self, transport: &T, stream_id: u64) -> Option<usize> {
        if !self.conn.h3_datagram_enabled() {
            return None;
        }
        crate::frame::h3_max_datagram_payload_size(transport.max_datagram_size()?, stream_id)
    }
    #[doc = "Encodes and sends an RFC 9297 HTTP/3 Datagram associated with client-initiated bidirectional `stream_id`."]
    pub fn send_datagram<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, payload: &[u8]) -> Result<usize, H3Error> {
        self.conn.ensure_app_data()?;
        bail_if!(!self.conn.h3_datagram_enabled(), H3Error::SettingsError);
        bail_if!(sid > MAX_VARINT || (sid & 0x03) != 0x00, H3Error::IdError);
        bail_if!(!self.conn.is_active_datagram_stream(sid), H3Error::RequestRejected);
        let qid = sid >> 2;
        let qid_len = varint_len(qid).ok_or(H3Error::IdError)?;
        if let Some(max_dg) = transport.max_datagram_size() {
            bail_if!(qid_len.saturating_add(payload.len()) > max_dg, H3Error::FrameTooLarge);
        }
        let mut prefix = [0u8; 8];
        let mut sink = marbhttp_header_secure::SliceSink::new(&mut prefix);
        encode_varint_vec(qid, &mut sink)?;
        transport.send_datagram_parts(sink.as_slice(), payload).map_err(|_| H3Error::ConnectionClosed)
    }
    #[inline]
    fn queue_tx_enc_buf(&mut self) {
        let Some(ext) = self.ext.as_deref_mut() else {
            return;
        };
        if ext.tx_enc_buf.is_empty() {
            return;
        } else if self.local_qpack_encoder_stream_id == NO_ID || ((self.finished_contiguous & LOCAL_ENC_OPENED) == 0 && ext.tx_enc_buf.len() <= 1) {
            ext.tx_enc_buf.clear();
            return;
        }
        let max_q = self.conn.config().qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD).min(self.conn.config().max_total_buffered_bytes);
        let cap = max_q.max(ext.pending_encoder_out.len().saturating_add(ext.tx_enc_buf.len()));
        let was_unopened = (self.finished_contiguous & LOCAL_ENC_OPENED) == 0;
        let enc_bytes = ext.tx_enc_buf.len().saturating_sub(usize::from(was_unopened));
        let _ = ext.pending_encoder_out.append(&ext.tx_enc_buf, cap);
        self.finished_contiguous |= LOCAL_ENC_OPENED;
        ext.tx_enc_buf.clear();
        let enc_id = self.local_qpack_encoder_stream_id;
        if was_unopened {
            self.conn.note_local_uni_stream_opened(enc_id, 0x02, false);
        }
        if enc_bytes > 0 {
            self.conn.note_qpack_stream_sent(true, enc_bytes);
        }
    }
    #[inline]
    fn prepare_qpack_encoder_stream(&mut self) -> Option<u64> {
        let enc_id = id_opt(self.local_qpack_encoder_stream_id)?;
        let max_q = self.max_qpack_buf();
        if self.ext.as_deref().is_some_and(|e| e.pending_encoder_out.len() >= max_q) {
            return None;
        } else if (self.finished_contiguous & LOCAL_ENC_OPENED) == 0 && self.ext.as_deref().is_none_or(|e| e.tx_enc_buf.is_empty()) {
            let _ = UniStreamType::QpackEncoder.encode(&mut self.ext_mut().tx_enc_buf);
        }
        let peer_cap = usize::try_from(self.conn.peer_settings().qpack_max_table_capacity).unwrap_or(usize::MAX);
        let cap = peer_cap.min(self.conn.config().qpack_max_table_capacity);
        if cap != self.conn.encoder().dynamic_table().max_capacity() {
            self.conn.encoder_mut().set_max_table_capacity(cap, None);
        }
        self.conn.encoder_mut().set_peer_max_table_capacity(peer_cap);
        Some(enc_id)
    }
    #[inline]
    fn flush_qpack_encoder_stream<T: QuicTransport>(&mut self, transport: &mut T) -> Result<(), H3Error> {
        self.queue_tx_enc_buf();
        if let Some(id) = id_opt(self.local_qpack_encoder_stream_id)
            && let Some(e) = self.ext.as_deref_mut()
            && !e.pending_encoder_out.is_empty()
        {
            Self::flush_uni_queue(transport, id, &mut e.pending_encoder_out)?;
        }
        Ok(())
    }
    define_send_hdr_methods! {
        "Encodes and sends a server Push response (`HEADERS` plus optional `DATA`) on opened push stream `uni_stream_id` (server role only)." => send_push_response(@push true, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) => (body, fin, false, encode_push_headers_checked, headers);
        "Encodes and sends a server Push response with per-header [`IndexingMode`] controls on opened push stream `uni_stream_id` (server role only)." => send_push_response_with_modes(@push true, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) => (body, fin, false, encode_push_headers_with_modes_checked, headers);
        "Sends trailing `HEADERS` with `FIN = true` on opened push stream `uni_stream_id` (server role only)." => send_push_trailers(@push true, trailers: &[(&[u8], &[u8])]) => (None, true, true, encode_push_trailers_checked, trailers);
        "Encodes and sends a `HEADERS` frame on bidirectional `stream_id`." => send_headers(@fast_pairs yes, headers: &[(&[u8], &[u8])], fin: bool) => (None, fin, false, encode_headers_checked, headers);
        "Encodes and sends a `HEADERS` frame on bidirectional `stream_id` with per-header [`IndexingMode`] controls." => send_headers_with_modes(headers: &[(&[u8], &[u8], IndexingMode)], fin: bool) => (None, fin, false, encode_headers_with_modes_checked, headers);
        "Encodes an HTTP/3 request (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id` (client role only)." => send_request(@role Client, @fast_pairs yes, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) => (body, fin, false, encode_headers_checked, headers);
        "Encodes an HTTP/3 request with per-header [`IndexingMode`] controls and sends it on `stream_id` (client role only)." => send_request_with_modes(@role Client, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) => (body, fin, false, encode_headers_with_modes_checked, headers);
        "Sends a trailing `HEADERS` frame on `stream_id` with `FIN = true`." => send_trailers(trailers: &[(&[u8], &[u8])]) => (None, true, true, encode_trailers_checked, trailers);
        "Sends a trailing `HEADERS` frame on `stream_id` with per-header [`IndexingMode`] controls and `FIN = true`." => send_trailers_with_modes(trailers: &[(&[u8], &[u8], IndexingMode)]) => (None, true, true, encode_trailers_with_modes_checked, trailers);
        "Encodes an HTTP/3 response (`HEADERS` frame plus optional `DATA` frame) and sends it on `stream_id` (server role only), merging any valid outbound `priority` response headers per RFC 9218 §8." => send_response(@role Server, @merge_prio true, @fast_pairs yes, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool) => (body, fin, false, encode_headers_checked, headers);
        "Encodes an HTTP/3 response with per-header [`IndexingMode`] controls and sends it on `stream_id` (server role only), merging any valid outbound `priority` response headers per RFC 9218 §8." => send_response_with_modes(@role Server, @merge_prio true, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool) => (body, fin, false, encode_headers_with_modes_checked, headers);
        "Encodes and sends an HTTP/3 response on `stream_id` (server role only) with an explicit RFC 9218 [`H3Priority`] override (the explicit `priority` argument takes precedence over any `priority` response header)." => send_response_with_priority(@role Server, @prio priority, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, fin: bool, priority: H3Priority) => (body, fin, false, encode_headers_checked, headers);
        "Encodes and sends an HTTP/3 response with per-header [`IndexingMode`] controls on `stream_id` (server role only) with an explicit RFC 9218 [`H3Priority`] override (the explicit `priority` argument takes precedence over any `priority` response header)." => send_response_with_modes_and_priority(@role Server, @prio priority, headers: &[(&[u8], &[u8], IndexingMode)], body: Option<&[u8]>, fin: bool, priority: H3Priority) => (body, fin, false, encode_headers_with_modes_checked, headers);
    }
    #[doc = "Encodes and sends an HTTP/3 request `HEADERS` frame from a [`marbhttp_header_secure::RequestHead`] on `stream_id` (client role only)."]
    pub fn send_request_head<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, head: &marbhttp_header_secure::RequestHead, scheme: &[u8], authority: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        bail_if!(self.conn.role() != H3Role::Client, H3Error::FrameUnexpected);
        self.send_headers_common::<false, false, T, _>(transport, stream_id, None, (fin, false), None, |c, w, e| c.encode_request_head_checked(stream_id, head, (scheme, authority), (0, fin), w, e))
    }
    #[doc = "Encodes and sends an HTTP/3 response from a [`marbhttp_header_secure::ResponseHead`] plus optional `DATA` frame on `stream_id` (server role only)."]
    pub fn send_response_head<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, head: &marbhttp_header_secure::ResponseHead, body: Option<&[u8]>, fin: bool) -> Result<usize, H3Error> {
        bail_if!(self.conn.role() != H3Role::Server, H3Error::FrameUnexpected);
        let blen = body.map_or(0, <[u8]>::len);
        self.send_headers_common::<false, true, T, _>(transport, stream_id, body, (fin, false), None, |c, w, e| c.encode_response_head_checked(stream_id, head, blen, fin, w, e))
    }
    #[doc = "Sends a streaming `DATA` frame chunk (auto-chunked to `max_frame_payload_size`) on `stream_id` without copying single-frame payloads into an intermediate heap staging buffer."]
    #[inline]
    pub fn send_data<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, payload: &[u8], fin: bool) -> Result<usize, H3Error> {
        self.send_data_common::<false, T>(transport, sid, payload, fin)
    }
    #[doc = "Flow-control-aware streaming `DATA` write: sizes the `DATA` frame to [`QuicTransport::stream_capacity`] when available, returning `(payload_bytes_accepted, wire_bytes_written)` or `Ok((0, 0))` when flow-control blocked."]
    #[inline(always)]
    pub fn send_data_partial<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, payload: &[u8], fin: bool) -> Result<(usize, usize), H3Error> {
        self.send_data_partial_dyn(&mut DynTransportRef(transport), sid, payload, fin)
    }
    #[inline(never)]
    fn send_data_partial_dyn(&mut self, transport: &mut DynTransportRef<'_>, sid: u64, payload: &[u8], fin: bool) -> Result<(usize, usize), H3Error> {
        self.conn.ensure_app_data()?;
        bail_if!(sid > MAX_VARINT || (sid & 0x03) != 0x00, H3Error::IdError);
        let _ = Self::check_out_data_len(self.get_bidi_out_state(sid), payload.len(), fin)?;
        if let Some(mut e) = self.conn.transport_bidi_opt_mut().and_then(|tb| tb.take_out_queue_entry(sid)) {
            let prio = self.conn.stream_priority(sid);
            match OutStreamQueue::flush_entry::<false, DynTransportRef<'_>>(transport, sid, &mut e.buf, &mut e.fin) {
                Ok(_) => {
                    if !e.buf.is_empty() || e.fin {
                        self.conn.transport_bidi_mut().insert_and_enqueue_out(sid, e, prio);
                        return Ok((0, 0));
                    }
                }
                Err(err) if err.is_stream_error() => {
                    self.on_bidi_stream_stopped(transport, sid);
                    return Err(err);
                }
                Err(err) => {
                    if !e.buf.is_empty() || e.fin {
                        self.conn.transport_bidi_mut().insert_and_enqueue_out(sid, e, prio);
                    }
                    return Err(err);
                }
            }
        }
        let (take, send_fin) = if let Some(cap) = transport.stream_capacity(sid) {
            if payload.is_empty() {
                (0, fin)
            } else {
                let fit = max_data_payload_for_capacity(cap);
                if fit == 0 {
                    return Ok((0, 0));
                }
                let t = payload.len().min(fit).min(self.conn.config().max_frame_payload_size);
                (t, fin && t == payload.len())
            }
        } else {
            (payload.len(), fin)
        };
        match self.send_data_common::<false, DynTransportRef<'_>>(transport, sid, &payload[..take], send_fin) {
            Ok(w) => Ok((take, w)),
            Err(H3Error::BufferTooSmall) => Ok((0, 0)),
            Err(e) => Err(e),
        }
    }
    #[doc = "Resets `stream_id` (bidirectional or locally initiated non-critical unidirectional) locally and notifies `transport` with `error_code`, flushing any QPACK cancellation."]
    #[inline(always)]
    pub fn reset_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, code: H3ErrorCode) -> Result<(), H3Error> {
        self.reset_stream_dyn(&mut DynTransportRef(transport), sid, code)
    }
    #[inline(never)]
    fn reset_stream_dyn(&mut self, transport: &mut DynTransportRef<'_>, sid: u64, code: H3ErrorCode) -> Result<(), H3Error> {
        bail_if!(sid > MAX_VARINT, H3Error::IdError);
        if (sid & 0x02) != 0 {
            let is_local_uni = (sid & 0x01) == u64::from(self.conn.role() == H3Role::Server);
            bail_if!(!is_local_uni, H3Error::IdError);
            bail_if!(self.is_local_critical_uni(sid), H3Error::ClosedCriticalStream);
            self.close_non_critical_uni(sid)?;
        } else {
            self.reset_bidi_stream(sid);
        }
        self.maybe_flush_aborted_wt_children(transport);
        self.flush_decoder_out(transport)?;
        transport.reset_stream(sid, code).map_err(|_| H3Error::ConnectionClosed)
    }
    #[doc = "Sends `STOP_SENDING` for a bidirectional stream, releasing its inbound driver/connection state and flushing any QPACK cancellation."]
    #[inline(always)]
    pub fn stop_sending_bidi_stream<T: QuicTransport>(&mut self, transport: &mut T, sid: u64, code: H3ErrorCode) -> Result<(), H3Error> {
        self.stop_sending_bidi_stream_dyn(&mut DynTransportRef(transport), sid, code)
    }
    #[inline(never)]
    fn stop_sending_bidi_stream_dyn(&mut self, transport: &mut DynTransportRef<'_>, sid: u64, code: H3ErrorCode) -> Result<(), H3Error> {
        bail_if!(sid > MAX_VARINT || (sid & 0x02) != 0, H3Error::IdError);
        if let Some(tb) = self.conn.transport_bidi_opt_mut() {
            tb.remove_in(sid);
        }
        if let Some(e) = self.ext.as_deref_mut() {
            e.pending_wt_bidi.remove(sid);
            e.aborted_wt_bidi.remove(sid);
        }
        self.conn.reset_request_stream(sid);
        self.maybe_flush_aborted_wt_children(transport);
        self.flush_decoder_out(transport)?;
        transport.stop_sending(sid, code).map_err(|_| H3Error::ConnectionClosed)
    }
    #[doc = "Resets a WebTransport stream (bidirectional or locally initiated non-critical unidirectional) using a 32-bit WebTransport application error code translated via [`crate::error::wt_error_to_h3`]."]
    #[inline(always)]
    pub fn reset_webtransport_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, error_code: u32) -> Result<(), H3Error> {
        self.reset_stream_dyn(&mut DynTransportRef(transport), stream_id, crate::error::wt_error_to_h3(error_code))
    }
    #[doc = "Sends `STOP_SENDING` for a WebTransport stream (bidirectional or peer-initiated non-critical unidirectional) using a 32-bit WebTransport application error code translated via [`crate::error::wt_error_to_h3`]."]
    #[inline(always)]
    pub fn stop_sending_webtransport_stream<T: QuicTransport>(&mut self, transport: &mut T, stream_id: u64, error_code: u32) -> Result<(), H3Error> {
        self.stop_sending_webtransport_stream_dyn(&mut DynTransportRef(transport), stream_id, error_code)
    }
    #[inline(never)]
    fn stop_sending_webtransport_stream_dyn(&mut self, transport: &mut DynTransportRef<'_>, stream_id: u64, error_code: u32) -> Result<(), H3Error> {
        let code = crate::error::wt_error_to_h3(error_code);
        if (stream_id & 0x02) != 0 {
            let is_local_uni = (stream_id & 0x01) == u64::from(self.conn.role() == H3Role::Server);
            bail_if!(stream_id > MAX_VARINT || is_local_uni, H3Error::IdError);
            bail_if!(
                self.is_local_critical_uni(stream_id)
                    || self.conn.control_stream_id() == Some(stream_id)
                    || self.conn.qpack_encoder_stream_id() == Some(stream_id)
                    || self.conn.qpack_decoder_stream_id() == Some(stream_id),
                H3Error::ClosedCriticalStream
            );
            self.close_non_critical_uni(stream_id)?;
            self.maybe_flush_aborted_wt_children(transport);
            self.flush_decoder_out(transport)?;
            return transport.stop_sending(stream_id, code).map_err(|_| H3Error::ConnectionClosed);
        }
        self.stop_sending_bidi_stream_dyn(transport, stream_id, code)
    }
    #[doc = "Sends a `DRAIN_WEBTRANSPORT_SESSION` capsule on an active WebTransport session stream (`fin = false`), marking the session as draining."]
    #[inline(always)]
    pub fn drain_webtransport_session<T: QuicTransport>(&mut self, transport: &mut T, session_id: u64) -> Result<usize, H3Error> {
        bail_if!(!self.conn.is_webtransport_session(session_id), H3Error::FrameUnexpected);
        self.send_capsule_dyn(&mut DynTransportRef(transport), session_id, &Capsule::DrainWebTransportSession, false)
    }
    #[doc = "Sends a `CLOSE_WEBTRANSPORT_SESSION` capsule with a 32-bit application `error_code` and UTF-8 `message` on an active WebTransport session stream (`fin = true`), closing the session, flushing aborted child streams, and rejecting buffered early streams."]
    #[inline(always)]
    pub fn close_webtransport_session_with_error<T: QuicTransport>(&mut self, transport: &mut T, session_id: u64, error_code: u32, message: &[u8]) -> Result<usize, H3Error> {
        self.close_webtransport_session_with_error_dyn(&mut DynTransportRef(transport), session_id, error_code, message)
    }
    #[inline(never)]
    fn close_webtransport_session_with_error_dyn(&mut self, transport: &mut DynTransportRef<'_>, session_id: u64, error_code: u32, message: &[u8]) -> Result<usize, H3Error> {
        bail_if!(!self.conn.is_webtransport_session(session_id), H3Error::FrameUnexpected);
        let written = self.send_capsule_dyn(transport, session_id, &Capsule::CloseWebTransportSession { error_code, message }, true)?;
        self.reject_buffered_wt_for_session(transport, session_id);
        Ok(written)
    }
    #[doc = "Queues an outbound 0-RTT or 1-RTT QUIC packet into the driver's UDP GSO batcher, flushing any prior batch through `transport` while enforcing RFC 9000 §8.1 anti-amplification limits."]
    pub fn queue_gso_packet<T: QuicTransport>(&mut self, transport: &mut T, packet: &[u8], level: crate::quic::EncryptionLevel, key_phase: bool) -> Result<usize, H3Error> {
        self.conn.lifecycle().ensure_open()?;
        if matches!(level, crate::quic::EncryptionLevel::ZeroRtt) {
            bail_if!(self.conn.lifecycle().zero_rtt_policy() == crate::quic::ZeroRttPolicy::Disabled, H3Error::InvalidEncryptionState);
        }
        let max_seg = transport.max_gso_segments().max(1);
        let seed = self.conn.hash_seed();
        {
            let gso = &mut Self::ensure_ext(&mut self.ext, seed).gso_batcher;
            if gso.is_empty() && gso.max_segments() != max_seg {
                gso.set_max_segments(max_seg);
            }
            if gso.try_push(packet, level, key_phase, Some(self.conn.lifecycle()))? == crate::quic::QuicGsoPushOutcome::Queued {
                return Ok(0);
            }
        }
        let flushed = self.flush_gso_batch(transport)?;
        let gso = &mut Self::ensure_ext(&mut self.ext, seed).gso_batcher;
        if gso.max_segments() != max_seg {
            gso.set_max_segments(max_seg);
        }
        match gso.try_push(packet, level, key_phase, Some(self.conn.lifecycle()))? {
            crate::quic::QuicGsoPushOutcome::Queued => Ok(flushed),
            crate::quic::QuicGsoPushOutcome::FlushRequired => Err(H3Error::AntiAmplificationLimit),
        }
    }
    #[doc = "Flushes any queued UDP GSO packet batch through `transport`, enforcing RFC 9000 §8.1 anti-amplification accounting before transmitting."]
    pub fn flush_gso_batch<T: QuicTransport>(&mut self, transport: &mut T) -> Result<usize, H3Error> {
        let Some(ext) = self.ext.as_deref_mut() else {
            return Ok(0);
        };
        if ext.gso_batcher.is_empty() {
            return Ok(0);
        }
        let sent = ext.gso_batcher.drain_with(Some(self.conn.lifecycle_mut()), |seg| transport.send_packet_batch(seg.data, seg.segment_size).map_err(|_| H3Error::ConnectionClosed))?;
        Ok(sent.unwrap_or(0))
    }
    #[doc = "Splits a UDP GRO coalesced receive buffer into individual datagrams, crediting RFC 9000 §8.1 anti-amplification bytes before invoking `on_datagram` for each datagram."]
    pub fn process_gro_datagrams<F: FnMut(&[u8], &mut H3Connection) -> Result<(), H3Error>>(&mut self, buf: &[u8], segment_size: usize, mut on_datagram: F) -> Result<usize, H3Error> {
        let mut count = 0usize;
        for dgram in crate::quic::split_gro_datagrams(buf, segment_size) {
            self.conn.lifecycle_mut().record_received_bytes(dgram.len());
            on_datagram(dgram, &mut self.conn)?;
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
struct StoppedStreamQueue {
    streams: Vec<(u64, u64)>,
    seen: IntSet,
}
#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
impl StoppedStreamQueue {
    #[inline]
    fn with_seed(seed: u64) -> Self {
        Self { streams: Vec::new(), seen: IntSet::with_seed(seed) }
    }
    #[cold]
    #[inline(never)]
    fn record(&mut self, sid: u64, code: u64) {
        if self.streams.len() < 1024 && !self.seen.contains(sid) {
            self.seen.insert(sid);
            self.streams.push((sid, code));
        }
    }
    #[inline]
    fn take_if_non_empty(&mut self) -> Option<Vec<(u64, u64)>> {
        if self.streams.is_empty() {
            return None;
        }
        self.seen.clear();
        Some(core::mem::take(&mut self.streams))
    }
}
#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
#[inline]
fn stream_data_event(stream_id: u64, data: &[u8], fin: bool) -> TransportEvent<'_> {
    if (stream_id & 0x02) != 0 {
        TransportEvent::UniStreamData { stream_id, data, fin }
    } else {
        TransportEvent::BidiStreamData { stream_id, data, fin }
    }
}
#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
#[inline]
fn stream_reset_event(stream_id: u64, code: u64) -> TransportEvent<'static> {
    let error_code = H3ErrorCode::from_u64(code);
    if (stream_id & 0x02) != 0 {
        TransportEvent::UniStreamReset { stream_id, error_code }
    } else {
        TransportEvent::BidiStreamReset { stream_id, error_code }
    }
}
#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
#[inline]
fn stream_stopped_event(stream_id: u64, code: u64) -> TransportEvent<'static> {
    let error_code = H3ErrorCode::from_u64(code);
    if (stream_id & 0x02) != 0 {
        TransportEvent::UniStreamStopped { stream_id, error_code }
    } else {
        TransportEvent::BidiStreamStopSending { stream_id, error_code }
    }
}
#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
#[inline]
fn dispatch_adapter_event<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(transport: &mut T, driver: &mut H3TransportDriver, ev: TransportEvent<'_>, on_event: &mut F) -> Result<(), H3Error> {
    match driver.process_event(transport, ev, on_event) {
        Err(e) if e.is_connection_error() => Err(e),
        _ => Ok(()),
    }
}
#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
#[inline]
fn sync_adapter_close(driver: &mut H3TransportDriver, frame: ConnectionCloseFrame<'_>) {
    if !driver.connection().lifecycle().is_closed() {
        driver.connection_mut().lifecycle_mut().on_connection_close(&frame);
    }
    driver.clear_on_close();
}
#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
#[inline]
fn poll_adapter_stopped<T: QuicTransport, F: FnMut(H3Event<'_>, &H3Connection)>(transport: &mut T, stopped: Vec<(u64, u64)>, driver: &mut H3TransportDriver, on_event: &mut F) -> Result<(), H3Error> {
    for (stream_id, code) in stopped {
        dispatch_adapter_event(transport, driver, stream_stopped_event(stream_id, code), on_event)?;
    }
    Ok(())
}
#[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
#[inline]
fn sync_adapter_zero_rtt(driver: &mut H3TransportDriver) -> Result<(), H3Error> {
    if !driver.connection().lifecycle().zero_rtt_accepted() && driver.connection().lifecycle().zero_rtt_policy() != crate::quic::ZeroRttPolicy::Disabled {
        driver.connection_mut().lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: crate::quic::QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 })?;
    }
    Ok(())
}

#[cfg(feature = "tokio-quiche")]
#[doc = "Minimal [`QuicTransport`] adapter wrapping a mutable [`tokio_quiche::quic::QuicheConnection`] with O(1) stream dispatch."]
pub struct TokioQuicheTransport<'a> {
    conn: &'a mut tokio_quiche::quic::QuicheConnection,
    stopped: StoppedStreamQueue,
}
#[cfg(feature = "tokio-quiche")]
impl core::fmt::Debug for TokioQuicheTransport<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokioQuicheTransport").field("is_established", &self.conn.is_established()).field("is_closed", &self.conn.is_closed()).finish_non_exhaustive()
    }
}
#[cfg(feature = "tokio-quiche")]
impl<'a> TokioQuicheTransport<'a> {
    #[doc = "Wraps a mutable `tokio-quiche` connection handle."]
    #[inline]
    pub fn new(conn: &'a mut tokio_quiche::quic::QuicheConnection) -> Self {
        Self::with_seed(conn, crate::default_hash_seed())
    }
    #[doc = "Wraps a mutable `tokio-quiche` connection handle with an explicit HashDoS `seed`."]
    #[inline]
    pub fn with_seed(conn: &'a mut tokio_quiche::quic::QuicheConnection, seed: u64) -> Self {
        Self { conn, stopped: StoppedStreamQueue::with_seed(seed) }
    }
    #[doc = "Returns a shared reference to the underlying `tokio-quiche` connection."]
    #[inline]
    pub fn connection(&self) -> &tokio_quiche::quic::QuicheConnection {
        self.conn
    }
    #[doc = "Returns a mutable reference to the underlying `tokio-quiche` connection."]
    #[inline]
    pub fn connection_mut(&mut self) -> &mut tokio_quiche::quic::QuicheConnection {
        self.conn
    }
    #[inline]
    fn is_disabled_zero_rtt(&self, driver: &H3TransportDriver) -> bool {
        !self.conn.is_established() && self.conn.is_in_early_data() && driver.connection().lifecycle().zero_rtt_policy() == crate::quic::ZeroRttPolicy::Disabled
    }
    #[doc = "Delivers any peer `STOP_SENDING` signals captured from `stream_send` into `driver` as `BidiStreamStopSending` or `UniStreamStopped` events."]
    #[inline]
    pub fn poll_stopped<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, mut on_event: F) -> Result<(), H3Error> {
        if let Some(stopped) = self.stopped.take_if_non_empty() {
            poll_adapter_stopped(self, stopped, driver, &mut on_event)?;
        }
        Ok(())
    }
    #[doc = "Synchronizes QUIC handshake/ALPN/0-RTT/close lifecycle state from `tokio-quiche` into `driver`."]
    pub fn sync_lifecycle(&mut self, driver: &mut H3TransportDriver) -> Result<(), H3Error> {
        if self.conn.is_closed() || self.conn.is_draining() {
            let frame = match self.conn.peer_error().or_else(|| self.conn.local_error()) {
                Some(pe) if pe.is_app => ConnectionCloseFrame::Application { error_code: pe.error_code, reason: &pe.reason },
                Some(pe) => ConnectionCloseFrame::Transport { error_code: pe.error_code, frame_type: 0, reason: &pe.reason },
                None => ConnectionCloseFrame::Application { error_code: H3ErrorCode::NoError.as_u64(), reason: &[] },
            };
            sync_adapter_close(driver, frame);
            return Ok(());
        }
        let alpn = self.conn.application_proto();
        if !alpn.is_empty() && !driver.connection().lifecycle().alpn_h3_negotiated() {
            driver.connection_mut().lifecycle_mut().on_handshake_alpn(alpn)?;
        }
        if !self.conn.is_established() && self.conn.is_in_early_data() {
            sync_adapter_zero_rtt(driver)?;
        }
        if self.conn.is_established() && !driver.connection().lifecycle().handshake_confirmed() {
            driver.connection_mut().lifecycle_mut().confirm_handshake()?;
        }
        Ok(())
    }
    #[doc = "Drains all currently queued inbound QUIC `DATAGRAM` frames into `driver` using `scratch`."]
    pub fn poll_datagrams<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, scratch: &mut [u8], mut on_event: F) -> Result<(), H3Error> {
        bail_if!(scratch.is_empty(), H3Error::BufferTooSmall);
        let disabled_zero_rtt = self.is_disabled_zero_rtt(driver);
        loop {
            match self.conn.dgram_recv(scratch) {
                Ok(len) => {
                    if !disabled_zero_rtt {
                        dispatch_adapter_event(self, driver, TransportEvent::Datagram { data: &scratch[..len] }, &mut on_event)?;
                    }
                }
                Err(Qe::Done) => break,
                Err(Qe::BufferTooShort) => return Err(H3Error::BufferTooSmall),
                Err(_) => return Err(H3Error::ConnectionClosed),
            }
        }
        Ok(())
    }
    #[doc = "Drains all currently readable QUIC streams, inbound datagrams, and captured peer `STOP_SENDING` signals into `driver` using `scratch`, syncing lifecycle state and isolating single-stream errors."]
    pub fn poll_readable<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, scratch: &mut [u8], mut on_event: F) -> Result<(), H3Error> {
        bail_if!(scratch.is_empty(), H3Error::BufferTooSmall);
        self.sync_lifecycle(driver)?;
        self.poll_datagrams(driver, scratch, &mut on_event)?;
        self.poll_stopped(driver, &mut on_event)?;
        for stream_id in self.conn.readable() {
            let is_uni = (stream_id & 0x02) != 0;
            let disabled_zero_rtt = self.is_disabled_zero_rtt(driver);
            if disabled_zero_rtt && is_uni {
                continue;
            }
            loop {
                match self.conn.stream_recv(stream_id, scratch) {
                    Ok((len, fin)) => {
                        if disabled_zero_rtt {
                            driver.isolate_bidi_stream_error(self, stream_id, H3Error::ZeroRttReplayRejected);
                            break;
                        }
                        match driver.process_event(self, stream_data_event(stream_id, &scratch[..len], fin), &mut on_event) {
                            Ok(()) if fin => break,
                            Ok(()) => {}
                            Err(e) if e.is_stream_error() => break,
                            Err(e) => return Err(e),
                        }
                    }
                    Err(Qe::Done) => break,
                    Err(Qe::BufferTooShort) => return Err(H3Error::BufferTooSmall),
                    Err(Qe::StreamReset(code)) => {
                        dispatch_adapter_event(self, driver, stream_reset_event(stream_id, code), &mut on_event)?;
                        break;
                    }
                    Err(Qe::StreamStopped(code)) => {
                        dispatch_adapter_event(self, driver, stream_stopped_event(stream_id, code), &mut on_event)?;
                        break;
                    }
                    Err(Qe::InvalidStreamState(_)) => {
                        if is_uni {
                            dispatch_adapter_event(self, driver, TransportEvent::UniStreamClosed { stream_id }, &mut on_event)?;
                        } else {
                            driver.isolate_bidi_stream_error(self, stream_id, H3Error::StreamStopped);
                            driver.maybe_flush_aborted_wt_children(self);
                        }
                        break;
                    }
                    Err(_) => return Err(H3Error::ConnectionClosed),
                }
            }
        }
        Ok(())
    }
    #[doc = "Drains all currently writable QUIC streams from `tokio-quiche`, notifies `driver` via [`H3TransportDriver::on_stream_writable`], flushes queued outbound data, and delivers any peer `STOP_SENDING` signals."]
    pub fn poll_writable<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, mut on_event: F) -> Result<usize, H3Error> {
        let mut any_writable = false;
        for stream_id in self.conn.writable() {
            driver.on_stream_writable(stream_id);
            any_writable = true;
        }
        let flushed = if any_writable {
            match driver.flush_pending(self) {
                Ok(n) => n,
                Err(e) if !e.is_connection_error() => 0,
                Err(e) => return Err(e),
            }
        } else {
            0
        };
        self.poll_stopped(driver, &mut on_event)?;
        Ok(flushed)
    }
    #[inline]
    fn send_stream_raw(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<Option<usize>, Qe> {
        match self.conn.stream_send(sid, data, fin) {
            Ok(n) => Ok(Some(n)),
            Err(Qe::Done | Qe::StreamLimit) => Ok(None),
            Err(Qe::StreamStopped(code)) => {
                self.stopped.record(sid, code);
                Err(Qe::StreamStopped(code))
            }
            Err(e) => Err(e),
        }
    }
    #[inline]
    fn shutdown_stream(&mut self, sid: u64, dir: Qs, code: H3ErrorCode) -> Result<(), Qe> {
        match self.conn.stream_shutdown(sid, dir, code.as_u64()) {
            Ok(()) | Err(Qe::Done | Qe::InvalidStreamState(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}
#[cfg(feature = "tokio-quiche")]
impl QuicTransport for TokioQuicheTransport<'_> {
    type Error = Qe;
    #[inline]
    fn is_stream_error(&self, err: &Qe) -> bool {
        matches!(err, Qe::StreamStopped(_) | Qe::StreamReset(_) | Qe::InvalidStreamState(_))
    }
    #[inline]
    fn max_datagram_size(&self) -> Option<usize> {
        self.conn.dgram_max_writable_len()
    }
    #[inline]
    fn stream_capacity(&mut self, sid: u64) -> Option<usize> {
        self.conn.stream_capacity(sid).ok()
    }
    #[inline]
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, Qe> {
        self.send_bidi_stream(sid, data, false)
    }
    #[inline]
    fn send_uni_stream_fin(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, Qe> {
        self.send_bidi_stream(sid, data, fin)
    }
    #[inline]
    fn send_uni_fin(&mut self, sid: u64) -> Result<bool, Qe> {
        self.send_bidi_fin(sid)
    }
    #[inline]
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, Qe> {
        if data.is_empty() && !fin {
            return Ok(0);
        }
        Ok(self.send_stream_raw(sid, data, fin)?.unwrap_or(0))
    }
    #[inline]
    fn send_bidi_fin(&mut self, sid: u64) -> Result<bool, Qe> {
        Ok(self.send_stream_raw(sid, &[], true)?.is_some())
    }
    #[inline]
    fn close_connection(&mut self, code: H3ErrorCode, reason: &[u8]) -> Result<(), Qe> {
        match self.conn.close(true, code.as_u64(), reason) {
            Ok(()) | Err(Qe::Done) => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[inline]
    fn reset_stream(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), Qe> {
        self.shutdown_stream(sid, Qs::Write, code)
    }
    #[inline]
    fn stop_sending(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), Qe> {
        self.shutdown_stream(sid, Qs::Read, code)
    }
    #[inline]
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, Qe> {
        match self.conn.dgram_send(data) {
            Ok(()) => Ok(data.len()),
            Err(Qe::Done) => Ok(0),
            Err(e) => Err(e),
        }
    }
    #[inline]
    fn set_stream_priority(&mut self, sid: u64, priority: H3Priority) -> Result<(), Qe> {
        match self.conn.stream_priority(sid, priority.urgency, priority.incremental) {
            Ok(()) | Err(Qe::Done | Qe::InvalidStreamState(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Error type returned by [`QuinnProtoTransport`].
#[cfg(feature = "quinn-proto")]
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuinnProtoError {
    #[doc = "The peer sent `STOP_SENDING` for the target stream with the given application error code."]
    Stopped(u64),
    #[doc = "The target stream is not open or has already been closed, finished, or reset."]
    ClosedStream,
    #[doc = "A stream ID or error code exceeded QUIC's 62-bit variable-length integer range."]
    InvalidVarInt,
    #[doc = "Sending an unreliable QUIC `DATAGRAM` frame failed."]
    SendDatagram(quinn_proto::SendDatagramError),
}
#[cfg(feature = "quinn-proto")]
impl core::fmt::Display for QuinnProtoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stopped(code) => write!(f, "quinn-proto stream stopped by peer (code {code})"),
            Self::ClosedStream => f.write_str("quinn-proto stream is closed or not open"),
            Self::InvalidVarInt => f.write_str("quinn-proto varint out of range"),
            Self::SendDatagram(e) => write!(f, "quinn-proto send datagram failed: {e}"),
        }
    }
}
#[cfg(feature = "quinn-proto")]
impl core::error::Error for QuinnProtoError {}

/// Metadata for a QUIC UDP transmit buffer produced by [`QuinnProtoTransport::poll_transmit_gso`],
/// preserving `quinn-proto` UDP GSO segmentation (`segment_size`).
#[cfg(feature = "quinn-proto")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuinnProtoTransmit {
    #[doc = "Destination UDP socket address."]
    pub destination: std::net::SocketAddr,
    #[doc = "Number of bytes written into the caller's transmit buffer."]
    pub size: usize,
    #[doc = "Optional UDP GSO segment size (`UDP_SEGMENT`) when multiple packets were coalesced."]
    pub segment_size: Option<usize>,
    #[doc = "Optional ECN codepoint requested by `quinn-proto`."]
    pub ecn: Option<quinn_proto::EcnCodepoint>,
}

/// Optional pure-Rust sans-IO [`QuicTransport`] adapter wrapping a mutable [`quinn_proto::Connection`].
///
/// Enabled via the `quinn-proto` Cargo feature (not enabled by default). Requires no BoringSSL or
/// async runtime; callers drive packet I/O on `quinn_proto::Endpoint` / `quinn_proto::Connection`
/// and use [`Self::poll_events`] (or [`Self::drain_stream_readable`]) to feed decoded stream,
/// datagram, and lifecycle events into [`H3TransportDriver`].
#[cfg(feature = "quinn-proto")]
pub struct QuinnProtoTransport<'a> {
    conn: &'a mut quinn_proto::Connection,
    now: std::time::Instant,
    max_dgram_size: Option<usize>,
    stopped: StoppedStreamQueue,
    last_close: Option<quinn_proto::ConnectionError>,
}
#[cfg(feature = "quinn-proto")]
impl core::fmt::Debug for QuinnProtoTransport<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QuinnProtoTransport").field("is_handshaking", &self.conn.is_handshaking()).field("is_closed", &self.conn.is_closed()).field("max_dgram_size", &self.max_dgram_size).finish_non_exhaustive()
    }
}
#[cfg(feature = "quinn-proto")]
impl<'a> QuinnProtoTransport<'a> {
    #[doc = "Wraps a mutable `quinn-proto` connection and current timestamp `now` as a [`QuicTransport`]."]
    #[inline]
    pub fn new(conn: &'a mut quinn_proto::Connection, now: std::time::Instant) -> Self {
        Self::with_seed(conn, now, crate::default_hash_seed())
    }
    #[doc = "Wraps a mutable `quinn-proto` connection and current timestamp `now` as a [`QuicTransport`] using an explicit hash `seed` for internal stream tracking."]
    #[inline]
    pub fn with_seed(conn: &'a mut quinn_proto::Connection, now: std::time::Instant, seed: u64) -> Self {
        let max_dgram_size = conn.datagrams().max_size();
        Self { conn, now, max_dgram_size, stopped: StoppedStreamQueue::with_seed(seed), last_close: None }
    }
    #[doc = "Updates the current timestamp used when closing the underlying `quinn-proto` connection."]
    #[inline]
    pub fn set_now(&mut self, now: std::time::Instant) {
        self.now = now;
    }
    #[doc = "Returns a shared reference to the underlying `quinn-proto` connection."]
    #[inline]
    pub fn connection(&self) -> &quinn_proto::Connection {
        self.conn
    }
    #[doc = "Returns a mutable reference to the underlying `quinn-proto` connection."]
    #[inline]
    pub fn connection_mut(&mut self) -> &mut quinn_proto::Connection {
        self.conn
    }
    #[doc = "Opens a new local QUIC stream in direction `dir`, returning its numeric stream ID if peer stream limits allow."]
    #[inline]
    pub fn open_stream(&mut self, dir: quinn_proto::Dir) -> Option<u64> {
        self.conn.streams().open(dir).map(u64::from)
    }
    #[doc = "Polls `quinn-proto` for up to `max_datagrams` coalesced/GSO-segmented UDP packets into `buf`, preserving `segment_size` for UDP GSO."]
    #[inline]
    pub fn poll_transmit_gso(&mut self, max_datagrams: usize, buf: &mut Vec<u8>) -> Option<QuinnProtoTransmit> {
        buf.clear();
        let tx = self.conn.poll_transmit(self.now, max_datagrams.max(1), buf)?;
        Some(QuinnProtoTransmit { destination: tx.destination, size: tx.size, segment_size: tx.segment_size, ecn: tx.ecn })
    }
    #[doc = "Splits a UDP GRO receive buffer into individual datagram slices and invokes `on_datagram` for each, returning the number of datagrams dispatched."]
    #[inline]
    pub fn handle_gro_datagrams<F: FnMut(&[u8])>(buf: &[u8], segment_size: usize, mut on_datagram: F) -> usize {
        let mut count = 0usize;
        for dgram in crate::quic::split_gro_datagrams(buf, segment_size) {
            on_datagram(dgram);
            count += 1;
        }
        count
    }
    #[inline]
    fn stream_id(sid: u64) -> Result<quinn_proto::StreamId, QuinnProtoError> {
        quinn_proto::VarInt::try_from(sid).map(quinn_proto::StreamId::from).map_err(|_| QuinnProtoError::InvalidVarInt)
    }
    #[inline]
    fn varint(v: u64) -> quinn_proto::VarInt {
        quinn_proto::VarInt::try_from(v).unwrap_or(quinn_proto::VarInt::MAX)
    }
    #[doc = "Delivers any peer `STOP_SENDING` signals captured during stream writes into `driver`."]
    #[inline]
    pub fn poll_stopped<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, mut on_event: F) -> Result<(), H3Error> {
        if let Some(stopped) = self.stopped.take_if_non_empty() {
            poll_adapter_stopped(self, stopped, driver, &mut on_event)?;
        }
        Ok(())
    }
    #[inline]
    fn is_disabled_zero_rtt(&self, driver: &H3TransportDriver) -> bool {
        self.conn.is_handshaking() && self.conn.has_0rtt() && driver.connection().lifecycle().zero_rtt_policy() == crate::quic::ZeroRttPolicy::Disabled
    }
    fn close_frame_from_error(reason: &quinn_proto::ConnectionError) -> ConnectionCloseFrame<'_> {
        match reason {
            quinn_proto::ConnectionError::ApplicationClosed(ac) => ConnectionCloseFrame::Application { error_code: ac.error_code.into_inner(), reason: &ac.reason },
            quinn_proto::ConnectionError::ConnectionClosed(cc) => ConnectionCloseFrame::Transport { error_code: u64::from(cc.error_code), frame_type: 0, reason: &cc.reason },
            quinn_proto::ConnectionError::TransportError(te) => ConnectionCloseFrame::Transport { error_code: u64::from(te.code), frame_type: 0, reason: te.reason.as_bytes() },
            quinn_proto::ConnectionError::TimedOut => ConnectionCloseFrame::Transport { error_code: crate::error::QuicTransportErrorCode::NoError.as_u64(), frame_type: 0, reason: b"timed out" },
            quinn_proto::ConnectionError::Reset => ConnectionCloseFrame::Transport { error_code: crate::error::QuicTransportErrorCode::NoError.as_u64(), frame_type: 0, reason: b"reset" },
            quinn_proto::ConnectionError::VersionMismatch => ConnectionCloseFrame::Transport { error_code: crate::error::QuicTransportErrorCode::NoError.as_u64(), frame_type: 0, reason: b"version mismatch" },
            quinn_proto::ConnectionError::LocallyClosed | quinn_proto::ConnectionError::CidsExhausted => ConnectionCloseFrame::Application { error_code: H3ErrorCode::NoError.as_u64(), reason: &[] },
        }
    }
    #[doc = "Synchronizes QUIC handshake/ALPN/0-RTT/close lifecycle state from `quinn-proto` into `driver`."]
    pub fn sync_lifecycle(&mut self, driver: &mut H3TransportDriver) -> Result<(), H3Error> {
        self.max_dgram_size = self.conn.datagrams().max_size();
        if self.conn.is_closed() || self.conn.is_drained() {
            let frame = self.last_close.as_ref().map_or(ConnectionCloseFrame::Application { error_code: H3ErrorCode::NoError.as_u64(), reason: &[] }, Self::close_frame_from_error);
            sync_adapter_close(driver, frame);
            return Ok(());
        }
        if !driver.connection().lifecycle().alpn_h3_negotiated() {
            if let Some(hs) = self.conn.crypto_session().handshake_data() {
                if let Some(alpn) = extract_alpn_common(&*hs) {
                    driver.connection_mut().lifecycle_mut().on_handshake_alpn(alpn)?;
                } else if !self.conn.is_handshaking() {
                    return Err(H3Error::InvalidAlpn);
                }
            } else if !self.conn.is_handshaking() {
                return Err(H3Error::InvalidAlpn);
            }
        }
        if self.conn.is_handshaking() && self.conn.has_0rtt() {
            sync_adapter_zero_rtt(driver)?;
        }
        if !self.conn.is_handshaking() && !driver.connection().lifecycle().handshake_confirmed() {
            driver.connection_mut().lifecycle_mut().confirm_handshake()?;
        }
        Ok(())
    }
    #[doc = "Drains all currently available ordered bytes (and FIN or RESET) from `stream_id` into `driver`."]
    pub fn drain_stream_readable<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, stream_id: u64, on_event: &mut F) -> Result<(), H3Error> {
        let id = Self::stream_id(stream_id).map_err(|_| H3Error::IdError)?;
        let is_uni = (stream_id & 0x02) != 0;
        let disabled_zero_rtt = self.is_disabled_zero_rtt(driver);
        if disabled_zero_rtt && is_uni {
            return Ok(());
        }
        loop {
            let next_item = {
                let mut recv = self.conn.recv_stream(id);
                let mut chunks = match recv.read(true) {
                    Ok(c) => c,
                    Err(quinn_proto::ReadableError::ClosedStream) => break,
                    Err(quinn_proto::ReadableError::IllegalOrderedRead) => return Err(H3Error::FrameError),
                };
                let res = chunks.next(65536);
                let _ = chunks.finalize();
                res
            };
            match next_item {
                Ok(chunk) if disabled_zero_rtt => {
                    let _ = chunk;
                    driver.isolate_bidi_stream_error(self, stream_id, H3Error::ZeroRttReplayRejected);
                    break;
                }
                Ok(Some(chunk)) => match driver.process_event(self, stream_data_event(stream_id, &chunk.bytes, false), &mut *on_event) {
                    Ok(()) => {}
                    Err(e) if e.is_stream_error() => break,
                    Err(e) => return Err(e),
                },
                Ok(None) => {
                    dispatch_adapter_event(self, driver, stream_data_event(stream_id, &[], true), on_event)?;
                    break;
                }
                Err(quinn_proto::ReadError::Blocked) => break,
                Err(quinn_proto::ReadError::Reset(code)) => {
                    dispatch_adapter_event(self, driver, stream_reset_event(stream_id, code.into_inner()), on_event)?;
                    break;
                }
            }
        }
        Ok(())
    }
    fn drain_accepted_uni_streams<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, on_event: &mut F) -> Result<(), H3Error> {
        if !self.is_disabled_zero_rtt(driver) && !(self.conn.is_closed() || self.conn.is_drained()) {
            while let Some(id) = self.conn.streams().accept(quinn_proto::Dir::Uni) {
                self.drain_stream_readable(driver, u64::from(id), on_event)?;
            }
        }
        Ok(())
    }
    #[doc = "Drains all pending `quinn_proto::Event` notifications, readable streams, datagrams, and `STOP_SENDING` signals into `driver`."]
    pub fn poll_events<F: FnMut(H3Event<'_>, &H3Connection)>(&mut self, driver: &mut H3TransportDriver, mut on_event: F) -> Result<(), H3Error> {
        if !(self.conn.is_closed() || self.conn.is_drained()) {
            self.sync_lifecycle(driver)?;
        }
        self.poll_stopped(driver, &mut on_event)?;
        self.drain_accepted_uni_streams(driver, &mut on_event)?;
        let mut has_datagrams = false;
        while let Some(ev) = self.conn.poll() {
            match ev {
                quinn_proto::Event::HandshakeDataReady | quinn_proto::Event::Connected => {
                    if !(self.conn.is_closed() || self.conn.is_drained()) {
                        self.sync_lifecycle(driver)?;
                        self.drain_accepted_uni_streams(driver, &mut on_event)?;
                    }
                }
                quinn_proto::Event::ConnectionLost { reason } => {
                    self.last_close = Some(reason);
                    self.sync_lifecycle(driver)?;
                }
                quinn_proto::Event::DatagramReceived => {
                    has_datagrams = true;
                }
                quinn_proto::Event::Stream(quinn_proto::StreamEvent::Opened { dir }) => {
                    if !(dir == quinn_proto::Dir::Uni && self.is_disabled_zero_rtt(driver)) {
                        while let Some(id) = self.conn.streams().accept(dir) {
                            self.drain_stream_readable(driver, u64::from(id), &mut on_event)?;
                        }
                    }
                }
                quinn_proto::Event::Stream(quinn_proto::StreamEvent::Readable { id }) => {
                    self.drain_stream_readable(driver, u64::from(id), &mut on_event)?;
                }
                quinn_proto::Event::Stream(quinn_proto::StreamEvent::Writable { id }) => {
                    driver.on_stream_writable(u64::from(id));
                    match driver.flush_pending(self) {
                        Ok(_) => {}
                        Err(e) if !e.is_connection_error() => {}
                        Err(e) => return Err(e),
                    }
                    self.poll_stopped(driver, &mut on_event)?;
                }
                quinn_proto::Event::Stream(quinn_proto::StreamEvent::Stopped { id, error_code }) => {
                    dispatch_adapter_event(self, driver, stream_stopped_event(u64::from(id), error_code.into_inner()), &mut on_event)?;
                }
                quinn_proto::Event::Stream(quinn_proto::StreamEvent::Finished { .. } | quinn_proto::StreamEvent::Available { .. }) | quinn_proto::Event::DatagramsUnblocked => {}
            }
        }
        if has_datagrams {
            let disabled_zero_rtt = self.is_disabled_zero_rtt(driver);
            while let Some(dg) = self.conn.datagrams().recv() {
                if !disabled_zero_rtt {
                    dispatch_adapter_event(self, driver, TransportEvent::Datagram { data: &dg }, &mut on_event)?;
                }
            }
        }
        if (self.conn.is_closed() || self.conn.is_drained()) && !driver.connection().lifecycle().is_closed() {
            self.sync_lifecycle(driver)?;
        }
        Ok(())
    }
    #[inline]
    fn record_stopped(&mut self, sid: u64, code: quinn_proto::VarInt) -> QuinnProtoError {
        let c = code.into_inner();
        self.stopped.record(sid, c);
        QuinnProtoError::Stopped(c)
    }
    #[inline]
    fn finish_stream(&mut self, sid: u64, id: quinn_proto::StreamId) -> Result<bool, QuinnProtoError> {
        match self.conn.send_stream(id).finish() {
            Ok(()) => Ok(true),
            Err(quinn_proto::FinishError::Stopped(code)) => Err(self.record_stopped(sid, code)),
            Err(quinn_proto::FinishError::ClosedStream) => Err(QuinnProtoError::ClosedStream),
        }
    }
    #[inline]
    fn finish_stream_id(&mut self, sid: u64) -> Result<bool, QuinnProtoError> {
        let id = Self::stream_id(sid)?;
        self.finish_stream(sid, id)
    }
    #[inline]
    fn write_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, QuinnProtoError> {
        let id = Self::stream_id(sid)?;
        if data.is_empty() {
            if fin {
                let _ = self.finish_stream(sid, id)?;
            }
            return Ok(0);
        }
        match self.conn.send_stream(id).write(data) {
            Ok(n) => {
                if fin && n == data.len() {
                    let _ = self.finish_stream(sid, id)?;
                }
                Ok(n)
            }
            Err(quinn_proto::WriteError::Blocked) => Ok(0),
            Err(quinn_proto::WriteError::Stopped(code)) => Err(self.record_stopped(sid, code)),
            Err(quinn_proto::WriteError::ClosedStream) => Err(QuinnProtoError::ClosedStream),
        }
    }
}
#[cfg(feature = "quinn-proto")]
impl QuicTransport for QuinnProtoTransport<'_> {
    type Error = QuinnProtoError;
    #[inline]
    fn is_stream_error(&self, err: &QuinnProtoError) -> bool {
        matches!(err, QuinnProtoError::Stopped(_) | QuinnProtoError::ClosedStream)
    }
    #[inline]
    fn max_datagram_size(&self) -> Option<usize> {
        self.max_dgram_size
    }
    #[inline]
    fn send_uni_stream(&mut self, sid: u64, data: &[u8]) -> Result<usize, QuinnProtoError> {
        self.write_stream(sid, data, false)
    }
    #[inline]
    fn send_uni_stream_fin(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, QuinnProtoError> {
        self.write_stream(sid, data, fin)
    }
    #[inline]
    fn send_uni_fin(&mut self, sid: u64) -> Result<bool, QuinnProtoError> {
        self.finish_stream_id(sid)
    }
    #[inline]
    fn send_bidi_stream(&mut self, sid: u64, data: &[u8], fin: bool) -> Result<usize, QuinnProtoError> {
        self.write_stream(sid, data, fin)
    }
    #[inline]
    fn send_bidi_fin(&mut self, sid: u64) -> Result<bool, QuinnProtoError> {
        self.finish_stream_id(sid)
    }
    #[inline]
    fn close_connection(&mut self, code: H3ErrorCode, reason: &[u8]) -> Result<(), QuinnProtoError> {
        self.conn.close(self.now, Self::varint(code.as_u64()), bytes::Bytes::copy_from_slice(reason));
        Ok(())
    }
    #[inline]
    fn reset_stream(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), QuinnProtoError> {
        let id = Self::stream_id(sid)?;
        let _ = self.conn.send_stream(id).reset(Self::varint(code.as_u64()));
        Ok(())
    }
    #[inline]
    fn stop_sending(&mut self, sid: u64, code: H3ErrorCode) -> Result<(), QuinnProtoError> {
        let id = Self::stream_id(sid)?;
        let _ = self.conn.recv_stream(id).stop(Self::varint(code.as_u64()));
        Ok(())
    }
    #[inline]
    fn send_datagram(&mut self, data: &[u8]) -> Result<usize, QuinnProtoError> {
        match self.conn.datagrams().send(bytes::Bytes::copy_from_slice(data), true) {
            Ok(()) => Ok(data.len()),
            Err(e) => Err(QuinnProtoError::SendDatagram(e)),
        }
    }
    #[inline]
    fn send_datagram_parts(&mut self, prefix: &[u8], payload: &[u8]) -> Result<usize, QuinnProtoError> {
        let total = prefix.len().saturating_add(payload.len());
        let mut buf = bytes::BytesMut::with_capacity(total);
        buf.extend_from_slice(prefix);
        buf.extend_from_slice(payload);
        match self.conn.datagrams().send(buf.freeze(), true) {
            Ok(()) => Ok(total),
            Err(e) => Err(QuinnProtoError::SendDatagram(e)),
        }
    }
    #[inline]
    fn set_stream_priority(&mut self, sid: u64, priority: H3Priority) -> Result<(), QuinnProtoError> {
        let id = Self::stream_id(sid)?;
        let quinn_prio = i32::from(7u8.saturating_sub(priority.urgency.min(7)));
        let _ = self.conn.send_stream(id).set_priority(quinn_prio);
        Ok(())
    }
    #[inline]
    fn max_gso_segments(&self) -> usize {
        crate::quic::DEFAULT_GSO_MAX_SEGMENTS
    }
}

#[cfg(any(feature = "quinn-proto", feature = "quinn"))]
pub(crate) fn extract_alpn_common(hs: &dyn core::any::Any) -> Option<&[u8]> {
    fn dc<'a, T: 'static>(hs: &'a dyn core::any::Any, f: impl FnOnce(&'a T) -> &'a [u8]) -> Option<&'a [u8]> {
        hs.downcast_ref::<T>().map(f)
    }
    #[cfg(feature = "quinn-proto-ring")]
    if let Some(alpn) = dc::<quinn_proto::crypto::rustls::HandshakeData>(hs, |d| d.protocol.as_deref().unwrap_or(&[])) {
        return Some(alpn);
    }
    #[cfg(all(feature = "quinn", not(feature = "quinn-proto-ring")))]
    if let Some(alpn) = dc::<quinn::crypto::rustls::HandshakeData>(hs, |d| d.protocol.as_deref().unwrap_or(&[])) {
        return Some(alpn);
    }
    dc::<Vec<u8>>(hs, Vec::as_slice)
        .or_else(|| dc::<Option<Vec<u8>>>(hs, |v| v.as_deref().unwrap_or(&[])))
        .or_else(|| dc::<&'static [u8]>(hs, |v| *v))
        .or_else(|| dc::<Option<&'static [u8]>>(hs, |v| v.unwrap_or(&[])))
        .or_else(|| dc::<alloc::string::String>(hs, alloc::string::String::as_bytes))
        .or_else(|| dc::<Option<alloc::string::String>>(hs, |v| v.as_deref().map_or(&[], str::as_bytes)))
        .or_else(|| dc::<&'static str>(hs, |v| v.as_bytes()))
        .or_else(|| dc::<Option<&'static str>>(hs, |v| v.map_or(&[], str::as_bytes)))
        .or_else(|| dc::<bytes::Bytes>(hs, AsRef::as_ref))
        .or_else(|| dc::<Option<bytes::Bytes>>(hs, |v| v.as_deref().unwrap_or(&[])))
}
