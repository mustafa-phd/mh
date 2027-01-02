//! Outbound HTTP/2 frame encoding, transactional HPACK emission, Server Push (`PUSH_PROMISE`), flow-control window deduction, and RFC 9297 capsule emission.

use super::{is_builtin_frame_type, H2Connection, H2PaddingPolicy, H2Role, StreamState, F_HAS_REM_MAX_HDR_LIST, GOAWAY_NONE};
use crate::{
    error::{ErrorCode, H2Error},
    frame::{encode_data_segments, encode_frame, write_client_preface, Capsule, Frame, FrameFlags, FrameHeader, FrameSegments, FrameType, StreamPriority, FRAME_HEADER_LEN, MAX_WINDOW_SIZE, STREAM_ID_MASK},
    hpack::{EncHit, HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE},
    outbound::{is_varied_tail_safe_name, write_header_block_frames, write_header_frames, H2OutboundKind, H2OutboundMeta, H2OutboundValidator, OutboundEncoder, OutboundHeaders, ValidatedSlotMeta},
    sched::{StreamInit, QUEUE_READY, QUEUE_WRITABLE},
    validate::RequestMethod,
};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, build_request_head_prefix, expected_response_body_len, format_status_bytes, response_head_prefix, write_atomic, RequestHeadPrefix},
    ByteSink,
};

macro_rules! h2_encode_aliases {
    ($($alias:ident($($arg:ident : $ty:ty),*) -> $target:ident, $doc:literal;)*) => {
        $(#[doc = $doc] #[inline] pub fn $alias(&mut self, $($arg: $ty,)* out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.$target($($arg,)* out) })*
    };
}

#[derive(Clone, Copy)]
struct CachedHeaderEmitCtx {
    stream_id: u32,
    end_stream: bool,
    precond: OutboundPrecond,
    max_f: u32,
    max_list: Option<u32>,
}

#[derive(Clone, Copy)]
enum OutboundPrecond {
    Request { sid: u32, end_stream: bool },
    PushPromise { assoc_sid: u32, promised_sid: u32 },
    InfoResponse { stream_id: u32 },
    FinalResponse { slot_res: Result<(u32, RequestMethod), H2Error>, end_stream: bool },
    Trailers { slot_res: Result<u32, H2Error> },
}

impl H2Connection {
    /// Appends the 24-byte client connection preface to `out` (client role only).
    pub fn write_client_preface(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        write_client_preface(out)
    }
    /// Encodes a client request (`HEADERS` + `CONTINUATION`) into `out`, returning the allocated odd stream ID.
    #[inline(always)]
    pub fn send_request(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        self.send_request_inner(end_stream, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }
    /// Encodes a client request from a [`marbhttp_header_secure::RequestHead`] into `out`, returning the allocated odd stream ID.
    pub fn send_request_head(&mut self, head: &marbhttp_header_secure::RequestHead, scheme: &[u8], authority: Option<&[u8]>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        let pre: RequestHeadPrefix<'_> = build_request_head_prefix(head, scheme, authority, false);
        self.send_request_inner(end_stream, &mut as_dyn_sink(out), OutboundHeaders::Head { prefix: pre.as_slice(), headers: head.headers(), skip_host: pre.skip_host, skip_protocol: pre.skip_protocol })
    }
    /// Encodes an RFC 8441 Extended `CONNECT` client request from explicit pseudo-headers and a [`marbhttp_header_secure::HeaderMap`] into `out`, returning the allocated odd stream ID.
    pub fn send_extended_connect_head(
        &mut self, protocol: &[u8], (scheme, authority, path): (&[u8], &[u8], &[u8]), headers: &marbhttp_header_secure::HeaderMap, end_stream: bool, out: &mut (impl ByteSink + ?Sized),
    ) -> Result<u32, H2Error> {
        let pre = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", protocol), (b":scheme", scheme), (b":authority", authority), (b":path", path)];
        self.send_request_inner(end_stream, &mut as_dyn_sink(out), OutboundHeaders::Head { prefix: &pre, headers, skip_host: true, skip_protocol: false })
    }
    /// Encodes a client request with per-header [`IndexingMode`] control into `out`.
    pub fn send_request_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        self.send_request_inner(end_stream, &mut as_dyn_sink(out), OutboundHeaders::Modes(headers))
    }
    /// Encodes an RFC 9113 §8.4 `PUSH_PROMISE` (+ `CONTINUATION`) on active client stream `stream_id`, returning the promised even stream ID (server only, requires `enable_push` on both sides).
    pub fn send_push_promise(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        self.send_push_promise_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }
    /// Encodes an RFC 9113 §8.4 `PUSH_PROMISE` with per-header [`IndexingMode`] control into `out`, returning the allocated even promised stream ID.
    pub fn send_push_promise_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        self.send_push_promise_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Modes(headers))
    }
    fn open_reserved_local_slot(&mut self, slot: u32) {
        let (remote_iws, local_iws) = (self.remote_initial_window_size, self.active_initial_window_size());
        let (writable, b, ready) = {
            let e = self.streams.get_slot_mut(slot);
            let delta = (remote_iws as i64) - (e.recv_window as i64);
            (e.send_window, e.recv_window, e.state) = (((e.send_window as i64) + delta) as i32, local_iws as i32, StreamState::HalfClosedRemote);
            (e.is_writable(), e.prio_bucket(), e.is_data_ready())
        };
        self.dec_reserved_stream(false);
        self.cold_mut().local_open_streams += 1;
        if writable && (self.queues.inner.is_some() || b != 6) {
            self.queues.on_window_opened_slot(&mut self.streams, slot, b, ready);
        }
    }
    fn send_informational_response_inner(&mut self, stream_id: u32, out: &mut dyn ByteSink, headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let (_, _, w) = self.validate_and_write_headers(stream_id, false, H2OutboundKind::Response { informational: true, is_connect: false }, headers, OutboundPrecond::InfoResponse { stream_id }, out)?;
        if let Some(slot) = self.streams.slot_of(stream_id).filter(|&s| self.streams.get_slot(s).state == StreamState::ReservedLocal) {
            self.open_reserved_local_slot(slot);
        }
        Ok(w)
    }
    /// Encodes a server `1xx` informational response into `out`.
    pub fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_informational_response_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }
    /// Encodes a server final response (`HEADERS` + `CONTINUATION`) into `out`.
    pub fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_response_inner(stream_id, end_stream, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }
    /// Encodes an RFC 8470 §5.2 `425 Too Early` final response (`:status: 425`, `content-length: 0`, `END_STREAM`) into `out`.
    pub fn send_too_early(&mut self, stream_id: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_response(stream_id, &marbhttp_header_secure::early_data::TOO_EARLY_H2_H3_HEADERS, true, out)
    }
    /// Encodes a server response from a [`marbhttp_header_secure::ResponseHead`] into `out`.
    pub fn send_response_head(&mut self, stream_id: u32, head: &marbhttp_header_secure::ResponseHead, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let (st, sb) = (head.status(), format_status_bytes(head.status()));
        let pre = response_head_prefix(&sb);
        let hdrs = OutboundHeaders::Head { prefix: &pre, headers: head.headers(), skip_host: false, skip_protocol: false };
        ensure!(st >= 200 || !end_stream, H2Error::ProtocolError);
        if st < 200 {
            return self.send_informational_response_inner(stream_id, &mut as_dyn_sink(out), hdrs);
        }
        self.send_response_inner(stream_id, end_stream, &mut as_dyn_sink(out), hdrs)
    }
    /// Encodes a server final response with per-header [`IndexingMode`] control into `out`.
    pub fn send_response_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_response_inner(stream_id, end_stream, &mut as_dyn_sink(out), OutboundHeaders::Modes(headers))
    }
    /// Encodes trailing `HEADERS` (`END_STREAM`) into `out`.
    pub fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }
    /// Encodes trailing `HEADERS` with per-header [`IndexingMode`] control into `out`.
    pub fn send_trailers_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Modes(headers))
    }
    /// Encodes trailing `HEADERS` (`END_STREAM`) from a [`marbhttp_header_secure::HeaderMap`] into `out`, lowercasing names, keeping sensitive entries never-indexed (`0x10`), and enforcing RFC 9113 trailer rules.
    ///
    /// ```
    /// use marbhttp_h2::{H2Config, H2Connection, H2Event, HeaderMap};
    ///
    /// let mut server = H2Connection::new(H2Config::new());
    /// let mut client = H2Connection::new_client(H2Config::new());
    /// let (mut c2s, mut s2c) = (Vec::new(), Vec::new());
    /// client.write_client_preface(&mut c2s).unwrap();
    /// let sid = client.send_request(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")], true, &mut c2s).unwrap();
    /// let pos = server.feed_preface(&c2s).unwrap();
    /// server.feed_frame(&c2s[pos..]).unwrap();
    /// server.send_response(sid, &[(b":status", b"200")], false, &mut s2c).unwrap();
    /// let mut trailers = HeaderMap::new();
    /// trailers.append(b"X-Checksum", b"sha256=ok").unwrap();
    /// server.send_trailers_map(sid, &trailers, &mut s2c).unwrap();
    /// let (_, n) = client.feed_frame(&s2c).unwrap();
    /// let (H2Event::Trailers { stream_id }, _) = client.feed_frame(&s2c[n..]).unwrap() else { unreachable!() };
    /// assert_eq!(stream_id, sid);
    /// assert_eq!(client.header_scratch().get(0), Some((b"x-checksum".as_slice(), b"sha256=ok".as_slice())));
    /// ```
    pub fn send_trailers_map(&mut self, stream_id: u32, headers: &marbhttp_header_secure::HeaderMap, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Head { prefix: &[], headers, skip_host: false, skip_protocol: false })
    }
    /// Encodes a `PING` or `PING ACK` frame into `out`.
    pub fn send_ping(&mut self, opaque_data: [u8; 8], ack: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        encode_frame(&Frame::Ping { ack, opaque_data }, out)
    }
    pub(crate) fn apply_recv_window_inc(&mut self, stream_id: u32, increment: u32) {
        if stream_id == 0 {
            self.conn_recv_window += increment as i32;
            self.replenish_data_frame_overhead(increment);
            let (new_win, cur_active) = (self.conn_recv_window.max(0) as u32, self.active_conn_recv_window());
            if new_win > cur_active || self.cold.is_some() {
                let c = self.cold_mut();
                (c.pending_conn_release, c.active_conn_recv_window) = (c.pending_conn_release.saturating_sub(increment), cur_active.max(new_win));
            }
            return;
        }
        let local_iws = self.active_initial_window_size();
        let Some(e) = self.streams.get_mut(stream_id) else { return };
        let delta = if e.state == StreamState::ReservedRemote {
            let d = (local_iws as i64) - (e.send_window as i64);
            (e.recv_window, e.send_window) = (((e.recv_window as i64) + d + (increment as i64)) as i32, local_iws as i32);
            d
        } else {
            (e.recv_window += increment as i32, 0).1
        };
        let new_win = e.recv_window.max(0) as u32;
        if let Some(c) = self.cold.as_deref_mut() {
            let _ = c.stream_pending_release.get_mut(stream_id as u64).map(|pr| *pr = pr.saturating_sub(increment));
            let _ = c.stream_recv_windows.get_mut(stream_id as u64).map(|w| w.active = (if delta != 0 { ((w.active as i64) + delta).clamp(0, MAX_WINDOW_SIZE as i64) as u32 } else { w.active }).max(new_win));
        }
    }
    pub(crate) fn validate_recv_window_inc(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        if stream_id == 0 {
            return crate::lifecycle::validate_window_inc_with_peak(self.conn_recv_window, increment, 0);
        }
        let (local_iws, pending_peak) = (self.active_initial_window_size(), self.pending_local_iws_peak_delta());
        let e = self.active_stream_mut(stream_id)?;
        ensure!(e.state != StreamState::ReservedLocal, H2Error::ProtocolError);
        let cur = if e.state == StreamState::ReservedRemote {
            let eff = (e.recv_window as i64) + ((local_iws as i64) - (e.send_window as i64));
            ensure!((i32::MIN as i64..=MAX_WINDOW_SIZE as i64).contains(&eff), H2Error::WindowOverflow);
            eff as i32
        } else {
            e.recv_window
        };
        crate::lifecycle::validate_window_inc_with_peak(cur, increment, pending_peak)
    }
    /// Transactionally replenishes the connection or stream receive window and encodes `WINDOW_UPDATE` into `out`.
    pub fn send_window_update(&mut self, stream_id: u32, increment: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.validate_recv_window_inc(stream_id, increment)?;
        encode_frame(&Frame::WindowUpdate { stream_id, increment }, out).inspect(|_| self.apply_recv_window_inc(stream_id, increment))
    }
    /// Resets `stream_id`, records it in the local-reset grace window, and encodes `RST_STREAM` into `out`.
    pub fn send_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(stream_id != 0 && self.is_known_stream(stream_id), H2Error::ProtocolError);
        encode_frame(&Frame::RstStream { stream_id, error_code }, out).inspect(|_| (self.remove_stream(stream_id), self.record_reset(stream_id, true)).1)
    }
    /// Records `last_stream_id` and encodes a `GOAWAY` frame into `out`.
    pub fn send_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_goaway_dyn(last_stream_id, error_code, debug_data, &mut as_dyn_sink(out))
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn disarm_goaway_timers(&mut self, last_stream_id: u32) {
        let empty = self.streams.is_empty();
        if let Some(t) = self.timers_mut_existing() {
            (t.idle_deadline_us, t.max_age_deadline_us) = (None, None);
            if last_stream_id < STREAM_ID_MASK {
                (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us) = (None, None);
                if empty {
                    t.max_age_grace_deadline_us = None;
                }
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn record_local_goaway(&mut self, last_stream_id: u32) {
        self.local_goaway_last_stream_id = last_stream_id + 1;
        self.disarm_goaway_timers(last_stream_id);
    }
    #[inline(never)]
    pub(crate) fn send_goaway_dyn(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(last_stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(self.local_goaway_last_stream_id == GOAWAY_NONE || last_stream_id < self.local_goaway_last_stream_id, H2Error::ProtocolError);
        ensure!(8usize.saturating_add(debug_data.len()) <= self.effective_max_send_frame_size() as usize, H2Error::FrameSizeError);
        let w = encode_frame(&Frame::GoAway { last_stream_id, error_code, debug_data }, out)?;
        self.record_local_goaway(last_stream_id);
        if error_code != ErrorCode::NoError {
            self.cold_mut().local_goaway_fatal = true;
        }
        Ok(w)
    }
    /// Encodes an RFC 9218 `PRIORITY_UPDATE` frame (`0x10`) for a request stream into `out` (client role only).
    pub fn send_priority_update(&mut self, prioritized_element_id: u32, priority_field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_priority_update_dyn(false, prioritized_element_id, priority_field_value, &mut as_dyn_sink(out))
    }
    /// Encodes an RFC 9218 `PRIORITY_UPDATE` frame (`0x11`) for a pushed stream into `out` (client role only).
    pub fn send_push_priority_update(&mut self, push_id: u32, priority_field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_priority_update_dyn(true, push_id, priority_field_value, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_priority_update_dyn(&mut self, push: bool, prioritized_element_id: u32, priority_field_value: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        ensure!(4usize.saturating_add(priority_field_value.len()) <= self.effective_max_send_frame_size() as usize, H2Error::FrameSizeError);
        encode_frame(&Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value }, out)
    }
    /// Encodes an RFC 7838 `ALTSVC` frame (`0x0a`) into `out` (server role only).
    pub fn send_altsvc(&mut self, stream_id: u32, origin: &[u8], field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!((stream_id == 0) != origin.is_empty(), H2Error::ProtocolError);
        ensure!(
            origin.len() <= u16::MAX as usize && 2usize.checked_add(origin.len()).and_then(|n| n.checked_add(field_value.len())).is_some_and(|l| l <= self.effective_max_send_frame_size() as usize),
            H2Error::FrameSizeError
        );
        encode_frame(&Frame::AltSvc { stream_id, origin, field_value }, out)
    }
    /// Encodes an RFC 8336 `ORIGIN` frame (`0x0c`) into `out` (server role only).
    pub fn send_origin(&mut self, origins: &[&[u8]], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let plen = marbhttp_header_secure::origin::payload_len(origins).map_err(|_| H2Error::FrameSizeError)?;
        ensure!(plen <= self.effective_max_send_frame_size() as usize, H2Error::FrameSizeError);
        out.reserve(FRAME_HEADER_LEN + plen);
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        FrameHeader { length: plen as u32, frame_type: FrameType::Origin, flags: 0, stream_id: 0 }.encode(&mut hdr)?;
        write_atomic(&mut as_dyn_sink(out), |out| -> Result<(), H2Error> {
            out.try_extend_from_slice(&hdr)?;
            marbhttp_header_secure::origin::encode_payload_into(origins, out).map(|_| ()).map_err(|e| match e {
                marbhttp_header_secure::origin::OriginEncodeError::SinkOverflow => H2Error::from(marbhttp_header_secure::SinkOverflow),
                _ => H2Error::FrameSizeError,
            })
        })
    }
    /// Encodes a validated HTTP/2 extension frame into `out`, rejecting core RFC 9113 (`0x00..=0x09`) and built-in (`0x0a`, `0x0c`, `0x10`, `0x11`) types and checking `STREAM_ID_MASK` and `remote_max_frame_size`.
    pub fn send_extension_frame(&mut self, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(!is_builtin_frame_type(frame_type), H2Error::ProtocolError);
        ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(payload.len() <= self.effective_max_send_frame_size() as usize, H2Error::FrameSizeError);
        encode_frame(&Frame::Unknown { header: FrameHeader { length: payload.len() as u32, frame_type: FrameType::from_u8(frame_type), flags, stream_id }, payload }, out)
    }
    h2_encode_aliases! {
        encode_origin(origins: &[&[u8]]) -> send_origin, "Alias for [`Self::send_origin`] matching `marbhttp-h3::H3Connection::encode_origin`.";
        encode_data(stream_id: u32, data: &[u8], end_stream: bool) -> send_data, "Encodes `DATA` frame(s) into `out` (alias for [`Self::send_data`] matching `marbhttp-h3::H3Connection::encode_data`).";
        encode_trailers(stream_id: u32, headers: &[(&[u8], &[u8])]) -> send_trailers, "Encodes trailing `HEADERS` into `out` (alias for [`Self::send_trailers`] matching `marbhttp-h3::H3Connection::encode_trailers`).";
        encode_trailers_map(stream_id: u32, headers: &marbhttp_header_secure::HeaderMap) -> send_trailers_map,
            "Encodes trailing `HEADERS` from a [`marbhttp_header_secure::HeaderMap`] into `out` (alias for [`Self::send_trailers_map`]).";
        encode_goaway(last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8]) -> send_goaway,
            "Records `last_stream_id` and encodes a `GOAWAY` frame into `out` (alias for [`Self::send_goaway`]).";
        encode_priority_update(prioritized_element_id: u32, priority_field_value: &[u8]) -> send_priority_update,
            "Encodes an RFC 9218 `PRIORITY_UPDATE` frame into `out` (alias for [`Self::send_priority_update`]).";
    }
    fn ensure_outbound(&mut self) -> &mut OutboundEncoder {
        let (cap, default_cap, seed, use_huffman) = (self.remote_header_table_size as usize, DEFAULT_HEADER_TABLE_SIZE.min(self.effective_encoder_header_table_size()), self.hpack.hash_seed(), self.config.use_huffman);
        let (pmin, pfin) = self.cold.as_deref_mut().map_or((None, None), |c| (c.outbound_pending_min.take(), c.outbound_pending_final.take()));
        self.outbound.get_or_insert_with(|| {
            let init_cap = if pmin.is_some() { default_cap } else { cap };
            let mut hpack = if seed != 0 { HpackEncoder::with_seed(init_cap, seed) } else { HpackEncoder::new(init_cap) };
            if !use_huffman {
                hpack.set_use_huffman(false);
            }
            if let Some(m) = pmin {
                hpack.queue_size_update(m as usize);
                if let Some(f) = pfin.filter(|&f| f != m) {
                    hpack.queue_size_update(f as usize);
                }
            }
            Box::new(OutboundEncoder { hpack, buf: Vec::new(), slot_meta: None })
        })
    }
    fn check_reserved_local_open(&self, e: &crate::sched::StreamEntry, max_out: u32, check_window: bool) -> Result<(), H2Error> {
        if e.state == StreamState::ReservedLocal {
            ensure!(self.local_open_streams() < max_out, H2Error::MaxConcurrentStreamsExceeded);
            if check_window {
                let next = (e.send_window as i64) + ((self.remote_initial_window_size as i64) - (e.recv_window as i64));
                ensure!((i32::MIN as i64..=MAX_WINDOW_SIZE as i64).contains(&next), H2Error::WindowOverflow);
            }
        }
        Ok(())
    }
    fn check_outbound_precond(&self, precond: OutboundPrecond, meta: H2OutboundMeta) -> Result<Option<u64>, H2Error> {
        let max_out = self.remote_max_concurrent_streams().map_or(self.config.max_local_concurrent_streams, |m| m.min(self.config.max_local_concurrent_streams));
        match precond {
            OutboundPrecond::Request { sid, end_stream } => {
                ensure!(sid <= STREAM_ID_MASK, H2Error::InvalidStreamId);
                ensure!(self.remote_goaway_last_stream_id == GOAWAY_NONE, H2Error::RefusedStream);
                ensure!(!(end_stream && meta.content_length.is_some_and(|cl| cl != 0)), H2Error::ContentLengthMismatch);
                ensure!(self.local_open_streams() < max_out, H2Error::MaxConcurrentStreamsExceeded);
                Ok(None)
            }
            OutboundPrecond::PushPromise { assoc_sid, promised_sid } => {
                ensure!(promised_sid <= STREAM_ID_MASK && (promised_sid & 1) == 0 && promised_sid != 0, H2Error::InvalidStreamId);
                ensure!(self.remote_goaway_last_stream_id == GOAWAY_NONE, H2Error::RefusedStream);
                ensure!(self.is_peer_initiated(assoc_sid), H2Error::ProtocolError);
                let assoc = self.streams.get(assoc_sid).ok_or(if self.is_known_closed(assoc_sid) { H2Error::StreamClosed } else { H2Error::ProtocolError })?;
                ensure!(matches!(assoc.state, StreamState::Open | StreamState::HalfClosedRemote) && !assoc.has_flag(crate::sched::FLAG_PUSHED), H2Error::ProtocolError);
                ensure!(self.cold.as_deref().map_or(0, |c| c.reserved_local_streams) < self.config.max_local_concurrent_streams, H2Error::MaxConcurrentStreamsExceeded);
                Ok(None)
            }
            OutboundPrecond::InfoResponse { stream_id } => {
                let slot = self.writable_stream_slot(stream_id, false)?;
                self.check_reserved_local_open(self.streams.get_slot(slot), max_out, true)?;
                Ok(None)
            }
            OutboundPrecond::FinalResponse { slot_res, end_stream } => {
                let (slot, method) = slot_res?;
                self.check_reserved_local_open(self.streams.get_slot(slot), max_out, !end_stream)?;
                let expected = expected_response_body_len(meta.status, meta.content_length, method);
                ensure!(!(end_stream && expected.is_some_and(|cl| cl != 0)), H2Error::ContentLengthMismatch);
                Ok(expected)
            }
            OutboundPrecond::Trailers { slot_res } => {
                let slot = slot_res?;
                let e = self.streams.get_slot(slot);
                ensure!(e.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
                let sid = e.sid;
                self.check_stream_out_body(slot, sid, 0, true)?;
                Ok(None)
            }
        }
    }
    #[inline(always)]
    const fn padded_wire_len(len: usize, pad_len: u8) -> usize {
        len + if pad_len > 0 { 1 + pad_len as usize } else { 0 }
    }
    fn data_pad_len(&mut self, padded: bool, chunk_len: usize, max_f: usize, rem_win: usize, rem_payload: usize) -> u8 {
        match padded {
            false => 0,
            true => self.select_pad_len(chunk_len, (max_f - chunk_len).min(rem_win.saturating_sub(rem_payload))),
        }
    }
    fn restore_padding_rng(&mut self, saved_rng: Option<u64>) {
        if let (Some(c), Some(r)) = (self.cold.as_deref_mut(), saved_rng) {
            c.padding_rng_state = r;
        }
    }
    fn write_headers_direct_parts(stream_id: u32, end_stream: bool, parts: &[&[u8]], total_len: usize, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        FrameHeader { length: total_len as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode(&mut hdr)?;
        let frame_len = FRAME_HEADER_LEN + total_len;
        if !out.claim_is_zero_fill()
            && let Some(dst) = out.try_claim_slice(frame_len)
        {
            dst[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
            let mut pos = FRAME_HEADER_LEN;
            for &p in parts {
                dst[pos..pos + p.len()].copy_from_slice(p);
                pos += p.len();
            }
            return Ok(frame_len);
        }
        if out.is_unbounded() {
            out.reserve(frame_len);
        }
        write_atomic(out, |out| -> Result<(), H2Error> {
            out.try_extend_from_slice(&hdr)?;
            for &p in parts {
                out.try_extend_from_slice(p)?;
            }
            Ok(())
        })
    }
    fn compute_header_pad_len(&mut self, precond: OutboundPrecond, plen: usize, max_f: u32) -> u8 {
        if self.config.outbound_padding == H2PaddingPolicy::Disabled {
            return 0;
        }
        let prefix = if matches!(precond, OutboundPrecond::PushPromise { .. }) { 4 } else { 0 };
        let max_body = (max_f as usize).saturating_sub(prefix);
        self.select_pad_len(prefix + plen.min(max_body), max_body)
    }
    fn emit_cached_exact(&mut self, ctx: CachedHeaderEmitCtx, slot: usize, sm: ValidatedSlotMeta, out: &mut dyn ByteSink) -> Result<(H2OutboundMeta, Option<u64>, usize), H2Error> {
        ensure!(ctx.max_list.is_none_or(|lim| (sm.total_list_size as usize) <= lim as usize), H2Error::HeaderListTooLarge);
        let extra = self.check_outbound_precond(ctx.precond, sm.meta)?;
        let plen = self.outbound.as_deref().and_then(|o| o.hpack.cached_wire_slice(slot)).map_or(0, <[u8]>::len);
        let saved_rng = self.cold.as_deref().map(|c| c.padding_rng_state);
        let pad_len = self.compute_header_pad_len(ctx.precond, plen, ctx.max_f);
        let ob = self.ensure_outbound();
        let Some(wire) = ob.hpack.cached_wire_slice(slot) else { return Err(H2Error::ProtocolError) };
        let write_res = match ctx.precond {
            OutboundPrecond::PushPromise { assoc_sid, promised_sid } => write_header_block_frames(assoc_sid, wire, ctx.max_f, pad_len, 4, out, |header_block, end_headers| Frame::PushPromise {
                stream_id: assoc_sid,
                end_headers,
                promised_stream_id: promised_sid,
                header_block,
                pad_len,
            }),
            _ if pad_len == 0 && plen <= ctx.max_f as usize => Self::write_headers_direct_parts(ctx.stream_id, ctx.end_stream, &[wire], plen, out),
            _ => write_header_frames(ctx.stream_id, ctx.end_stream, wire, ctx.max_f, pad_len, out),
        };
        let w = write_res.inspect_err(|_| self.restore_padding_rng(saved_rng))?;
        if let Some(tm) = self.timers_mut_existing() {
            tm.reset_ping_strikes = true;
        }
        Ok((sm.meta, extra, w))
    }
    fn try_emit_cached_varied_tail(
        &mut self, ctx: CachedHeaderEmitCtx, slot: usize, sm: ValidatedSlotMeta, (lk, lv): (&[u8], &[u8]), out: &mut dyn ByteSink,
    ) -> Result<Option<(H2OutboundMeta, Option<u64>, usize)>, H2Error> {
        if !sm.varied_tail_safe {
            return Ok(None);
        }
        ensure!(lv.len() <= self.config.header_security.max_value, H2Error::HeaderSecurity(marbhttp_header_secure::SecureError::TooLarge));
        ensure!(super::is_valid_h2_field_value(lv), H2Error::InvalidHeaderValue);
        let new_list = (sm.prefix_list_size as usize).saturating_add(lk.len()).saturating_add(lv.len()).saturating_add(32);
        ensure!(ctx.max_list.is_none_or(|lim| new_list <= lim as usize), H2Error::HeaderListTooLarge);
        let Some(chk) = self.outbound.as_deref().and_then(|o| o.hpack.check_varied_tail_fast(slot, lv)) else {
            return Ok(None);
        };
        let extra = self.check_outbound_precond(ctx.precond, sm.meta)?;
        let saved_rng = self.cold.as_deref().map(|c| c.padding_rng_state);
        let mut vbuf = [0u8; 128];
        let vlen_opt = self.outbound.as_deref_mut().and_then(|o| o.hpack.encode_varied_tail_val_stack(lv, chk.hash, &mut vbuf));
        let prefix_len = self.outbound.as_deref().and_then(|o| o.hpack.cached_prefix_wire_slice(slot)).map_or(0, <[u8]>::len);
        if let Some(vlen) = vlen_opt {
            let plen = prefix_len + vlen;
            let pad_len = self.compute_header_pad_len(ctx.precond, plen, ctx.max_f);
            if !matches!(ctx.precond, OutboundPrecond::PushPromise { .. }) && pad_len == 0 && plen <= ctx.max_f as usize {
                let ob = self.ensure_outbound();
                let Some(pwire) = ob.hpack.cached_prefix_wire_slice(slot) else { return Err(H2Error::ProtocolError) };
                let write_res = Self::write_headers_direct_parts(ctx.stream_id, ctx.end_stream, &[pwire, &vbuf[..vlen]], plen, out);
                let w = write_res.inspect_err(|_| self.restore_padding_rng(saved_rng))?;
                if let Some(o) = self.outbound.as_deref_mut() {
                    o.hpack.commit_varied_tail_fp(chk.fp_update);
                }
                if let Some(tm) = self.timers_mut_existing() {
                    tm.reset_ping_strikes = true;
                }
                return Ok(Some((sm.meta, extra, w)));
            }
        }
        {
            let ob = self.ensure_outbound();
            ob.buf.clear();
            let Some(pwire) = ob.hpack.cached_prefix_wire_slice(slot) else { return Err(H2Error::ProtocolError) };
            ob.buf.extend_from_slice(pwire);
            if let Some(vlen) = vlen_opt {
                ob.buf.extend_from_slice(&vbuf[..vlen]);
            } else {
                ob.hpack.encode_tail_str_into(lv, &mut ob.buf);
            }
        }
        let plen = self.outbound.as_deref().map_or(0, |o| o.buf.len());
        let pad_len = self.compute_header_pad_len(ctx.precond, plen, ctx.max_f);
        let ob = self.ensure_outbound();
        let write_res = match ctx.precond {
            OutboundPrecond::PushPromise { assoc_sid, promised_sid } => write_header_block_frames(assoc_sid, &ob.buf, ctx.max_f, pad_len, 4, out, |header_block, end_headers| Frame::PushPromise {
                stream_id: assoc_sid,
                end_headers,
                promised_stream_id: promised_sid,
                header_block,
                pad_len,
            }),
            _ if pad_len == 0 && plen <= ctx.max_f as usize => Self::write_headers_direct_parts(ctx.stream_id, ctx.end_stream, &[&ob.buf], plen, out),
            _ => write_header_frames(ctx.stream_id, ctx.end_stream, &ob.buf, ctx.max_f, pad_len, out),
        };
        let w = write_res.inspect_err(|_| self.restore_padding_rng(saved_rng))?;
        if let Some(o) = self.outbound.as_deref_mut() {
            o.hpack.commit_varied_tail_fp(chk.fp_update);
        }
        if let Some(tm) = self.timers_mut_existing() {
            tm.reset_ping_strikes = true;
        }
        Ok(Some((sm.meta, extra, w)))
    }
    #[inline(never)]
    fn validate_and_write_headers<'a>(
        &mut self, stream_id: u32, end_stream: bool, kind: H2OutboundKind, headers: OutboundHeaders<'a>, precond: OutboundPrecond, out: &mut dyn ByteSink,
    ) -> Result<(H2OutboundMeta, Option<u64>, usize), H2Error> {
        let (max_f, max_list, kind_tag) = (self.effective_max_send_frame_size(), self.has_flag(F_HAS_REM_MAX_HDR_LIST).then_some(self.remote_max_header_list_size), kind.tag());
        let emit_ctx = CachedHeaderEmitCtx { stream_id, end_stream, precond, max_f, max_list };
        let mut pre_sigs = None;
        if let OutboundHeaders::Pairs(pairs) = headers
            && self.outbound.is_some()
        {
            let mru = self.outbound.as_deref().and_then(|o| o.hpack.probe_cached_pairs_mru(pairs).and_then(|(slot, sig, hit)| o.get_slot_meta(slot, sig, kind_tag).map(|sm| (slot, hit, sm))));
            if let Some((slot, hit, sm)) = mru {
                match hit {
                    EncHit::Exact => return self.emit_cached_exact(emit_ctx, slot, sm, out),
                    EncHit::VariedTailVal => {
                        if let Some(res) = self.try_emit_cached_varied_tail(emit_ctx, slot, sm, pairs[pairs.len() - 1], out)? {
                            return Ok(res);
                        }
                    }
                    EncHit::Miss => {}
                }
            } else {
                let (set_hit, sigs) = self.outbound.as_deref_mut().map_or((None, None), |o| {
                    let probe = o.hpack.probe_cached_pairs_set(pairs);
                    (probe.hit.and_then(|(slot, sig)| o.get_slot_meta(slot, sig, kind_tag).map(|sm| (slot, sm))), probe.sigs)
                });
                pre_sigs = sigs;
                if let Some((slot, sm)) = set_hit {
                    return self.emit_cached_exact(emit_ctx, slot, sm, out);
                }
            }
        }
        let crumble = self.config.crumble_cookies;
        let (had_outbound, (saved_min, saved_fin), saved_rng) =
            (self.outbound.is_some(), self.cold.as_deref().map_or((None, None), |c| (c.outbound_pending_min, c.outbound_pending_final)), self.cold.as_deref().map(|c| c.padding_rng_state));
        let _ = self.ensure_outbound();
        let (start_flags, start_gen) = self.outbound.as_deref().map_or((3, 0), |o| (o.hpack.fast_flags(), o.hpack.dyn_gen()));
        let encoded = {
            let mut val = H2OutboundValidator::new(kind, max_list, &self.config.header_security);
            let Some(ob) = self.outbound.as_deref_mut() else { return Err(H2Error::ProtocolError) };
            ob.buf.clear();
            ob.buf.extend_from_slice(&[0u8; FRAME_HEADER_LEN]);
            ob.hpack.encode_validated_deferred(headers, &mut val, crumble, &mut ob.buf).and_then(|log| Ok((log, val.finish()?, val.total_list_size())))
        };
        let res = encoded.and_then(|(log, meta, total_list_size)| {
            let extra = self.check_outbound_precond(precond, meta)?;
            let plen = self.outbound.as_deref().map_or(0, |o| o.buf.len() - FRAME_HEADER_LEN);
            let pad_len = self.compute_header_pad_len(precond, plen, max_f);
            let ob = self.ensure_outbound();
            let w =
                match precond {
                    OutboundPrecond::PushPromise { assoc_sid, promised_sid } => write_header_block_frames(assoc_sid, &ob.buf[FRAME_HEADER_LEN..], max_f, pad_len, 4, out, |header_block, end_headers| {
                        Frame::PushPromise { stream_id: assoc_sid, end_headers, promised_stream_id: promised_sid, header_block, pad_len }
                    })?,
                    _ if pad_len == 0 && plen <= max_f as usize => {
                        let mut hdr = [0u8; FRAME_HEADER_LEN];
                        FrameHeader { length: plen as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode(&mut hdr)?;
                        ob.buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
                        out.try_extend_from_slice(&ob.buf).map_err(H2Error::from)?;
                        ob.buf.len()
                    }
                    _ => write_header_frames(stream_id, end_stream, &ob.buf[FRAME_HEADER_LEN..], max_f, pad_len, out)?,
                };
            ob.hpack.commit_tx_log(&log);
            ob.hpack.commit_pending_size_updates();
            if let OutboundHeaders::Pairs(pairs) = headers
                && !log.has_sensitive
                && !log.has_crumbled_cookie
                && !pairs.is_empty()
                && (start_flags <= 1 || (start_flags == 2 && ob.hpack.dyn_gen() == start_gen))
                && let Ok(total_u32) = u32::try_from(total_list_size)
                && let Some((slot, sig)) = ob.hpack.maybe_cache_pairs_slot(pairs, start_flags, &ob.buf[FRAME_HEADER_LEN..], log.tail_meta, pre_sigs)
            {
                let (lk, lv) = pairs[pairs.len() - 1];
                let tail_list = lk.len().saturating_add(lv.len()).saturating_add(32);
                let prefix_list_size = total_list_size.saturating_sub(tail_list) as u32;
                ob.set_slot_meta(slot, ValidatedSlotMeta { sig, kind_tag, varied_tail_safe: is_varied_tail_safe_name(lk), total_list_size: total_u32, prefix_list_size, meta });
            }
            if let Some(tm) = self.timers_mut_existing() {
                tm.reset_ping_strikes = true;
            }
            Ok((meta, extra, w))
        });
        if res.is_err() {
            if !had_outbound {
                self.outbound = None;
            }
            if let Some(c) = self.cold.as_deref_mut() {
                (c.outbound_pending_min, c.outbound_pending_final) = (saved_min, saved_fin);
            }
            self.restore_padding_rng(saved_rng);
        }
        res
    }
    fn send_request_inner(&mut self, end_stream: bool, out: &mut dyn ByteSink, headers: OutboundHeaders<'_>) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        let sid = self.next_local_stream_id();
        let (meta, _, _) =
            self.validate_and_write_headers(sid, end_stream, H2OutboundKind::Request { allow_connect_proto: self.remote_enable_connect_protocol() }, headers, OutboundPrecond::Request { sid, end_stream }, out)?;
        self.last_local_stream_id = sid;
        let state = if end_stream { StreamState::HalfClosedLocal } else { StreamState::Open };
        self.insert_stream(
            sid,
            StreamInit { state, expected: None, out_expected: meta.content_length, headers_received: false, local_headers_sent: true, method: meta.method, priority: meta.priority.apply(StreamPriority::DEFAULT) },
        )?;
        if meta.is_ext_connect {
            self.mark_ext_connect_cold(sid, meta.is_wt_session);
        }
        Ok(sid)
    }
    fn send_push_promise_inner(&mut self, assoc_sid: u32, out: &mut dyn ByteSink, headers: OutboundHeaders<'_>) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Server && self.config.enable_push && self.peer_enable_push(), H2Error::ProtocolError);
        let pid = self.next_local_stream_id();
        let (meta, _, _) = self.validate_and_write_headers(assoc_sid, false, H2OutboundKind::PushPromise, headers, OutboundPrecond::PushPromise { assoc_sid, promised_sid: pid }, out)?;
        self.last_local_stream_id = pid;
        let priority = meta.priority.apply(StreamPriority::DEFAULT);
        self.insert_stream(pid, StreamInit { state: StreamState::ReservedLocal, expected: None, out_expected: None, headers_received: false, local_headers_sent: false, method: meta.method, priority })?;
        let base_remote_iws = self.remote_initial_window_size as i32;
        if let Some(e) = self.streams.get_mut(pid) {
            e.set_flag(crate::sched::FLAG_PUSHED, true);
            e.recv_window = base_remote_iws;
        }
        self.cold_mut().reserved_local_streams = self.cold_mut().reserved_local_streams.saturating_add(1);
        Ok(pid)
    }
    fn send_response_inner(&mut self, stream_id: u32, end_stream: bool, out: &mut dyn ByteSink, headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let slot_res = self.writable_stream_slot(stream_id, false).map(|s| (s, self.streams.get_slot(s).request_method()));
        let is_c = matches!(slot_res, Ok((_, RequestMethod::Connect)));
        let (meta, expected, w) =
            self.validate_and_write_headers(stream_id, end_stream, H2OutboundKind::Response { informational: false, is_connect: is_c }, headers, OutboundPrecond::FinalResponse { slot_res, end_stream }, out)?;
        let (slot, _) = slot_res?;
        self.set_cold_stream_opt(stream_id, expected, |c| &mut c.out_body_remaining);
        let e = self.streams.get_slot_mut(slot);
        e.set_flag(crate::sched::FLAG_HAS_OUT_CL, expected.is_some());
        e.set_flag(crate::sched::FLAG_LOCAL_HDRS_SENT, true);
        if meta.status >= 300 && e.request_method() == RequestMethod::Connect {
            self.clear_connect_flags_slot(slot);
        }
        let state = self.streams.get_slot(slot).state;
        if state == StreamState::ReservedLocal {
            if end_stream {
                self.remove_stream_slot(slot);
                self.record_clean_completion();
            } else {
                self.open_reserved_local_slot(slot);
            }
        } else if end_stream {
            self.close_stream_side_slot(slot, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
        }
        if !end_stream && !meta.priority.is_empty() {
            let prio = meta.priority.apply(self.streams.get_slot(slot).priority());
            self.set_stream_priority(stream_id, prio);
        }
        Ok(w)
    }
    fn send_trailers_inner(&mut self, stream_id: u32, out: &mut dyn ByteSink, headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let slot_res = self.writable_stream_slot(stream_id, true);
        let (_, _, w) = self.validate_and_write_headers(stream_id, true, H2OutboundKind::Trailers, headers, OutboundPrecond::Trailers { slot_res }, out)?;
        let slot = slot_res?;
        self.close_stream_side_slot(slot, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
        Ok(w)
    }
    fn finish_data_write(&mut self, slot: u32, flow_len: usize, body_len: usize, end_stream: bool, reset_ping: bool) {
        if reset_ping && let Some(tm) = self.timers_mut_existing() {
            tm.reset_ping_strikes = true;
        }
        if flow_len > 0 {
            let flow = flow_len as i32;
            self.conn_send_window -= flow;
            let e = self.streams.get_slot_mut(slot);
            e.send_window -= flow;
            let (sid, b, dep, inc, has_cl) = (e.sid, e.prio_bucket(), e.send_window <= 0, e.priority().incremental, e.has_flag(crate::sched::FLAG_HAS_OUT_CL));
            if body_len > 0
                && has_cl
                && let Some(rem) = self.cold.as_deref_mut().and_then(|c| c.out_body_remaining.get_mut(sid as u64))
            {
                *rem -= body_len as u64;
            }
            if !end_stream {
                let e = self.streams.get_slot(slot);
                let (rw, rr) = (
                    inc && self.queues.slot_has_next::<QUEUE_WRITABLE>(slot) && e.has_flag(crate::sched::FLAG_WRITABLE_LINKED),
                    inc && self.queues.slot_has_next::<QUEUE_READY>(slot) && e.has_flag(crate::sched::FLAG_READY_LINKED),
                );
                self.queues.on_data_sent_slot(&mut self.streams, slot, b, dep, rw, rr);
            }
        }
        if end_stream {
            self.close_stream_side_slot(slot, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
        }
    }
    fn check_send_data_slot(&self, stream_id: u32, len: usize, end_stream: bool) -> Result<u32, H2Error> {
        let slot = self.writable_stream_slot(stream_id, true)?;
        let e = self.streams.get_slot(slot);
        self.check_stream_out_body(slot, stream_id, len, end_stream)?;
        ensure!(len == 0 || ((len as i64) <= (self.conn_send_window as i64) && (len as i64) <= (e.send_window as i64)), H2Error::FlowControlError);
        Ok(slot)
    }
    /// Encodes `DATA` frame(s) respecting peer `max_frame_size` and deducting connection & stream send windows.
    #[inline(always)]
    pub fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_data_vectored(stream_id, &[data], end_stream, out)
    }
    fn prepare_partial_data(&self, stream_id: u32, total: usize, end_stream: bool) -> Result<(u32, usize), H2Error> {
        let slot = self.writable_stream_slot(stream_id, true)?;
        let send_win = self.streams.get_slot(slot).send_window;
        self.check_stream_out_body(slot, stream_id, total, end_stream)?;
        Ok((slot, self.conn_send_window.min(send_win).max(0) as usize))
    }
    fn partial_data_plan(&self, stream_id: u32, total: usize, end_stream: bool) -> Result<Option<(u32, usize, bool)>, H2Error> {
        let (slot, avail) = self.prepare_partial_data(stream_id, total, end_stream)?;
        let n = total.min(avail);
        Ok((total == 0 || avail != 0).then_some((slot, n, end_stream && n == total)))
    }
    #[inline(never)]
    fn send_data_slices_partial_dyn(&mut self, stream_id: u32, chunks: &[&[u8]], total: usize, end_stream: bool, out: &mut dyn ByteSink) -> Result<(usize, usize), H2Error> {
        let Some((slot, n, end)) = self.partial_data_plan(stream_id, total, end_stream)? else { return Ok((0, 0)) };
        Ok((n, self.write_data_slices(stream_id, slot, if n == 0 { &[] } else { chunks }, n, end, out)?))
    }
    /// Encodes as much of `data` as fits in available send windows, returning `(payload_bytes_sent, wire_bytes_written)`.
    #[inline(always)]
    pub fn send_data_partial(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
        self.send_data_slices_partial_dyn(stream_id, &[data], data.len(), end_stream, &mut as_dyn_sink(out))
    }
    fn checked_chunks_len(chunks: &[&[u8]]) -> Result<usize, H2Error> {
        chunks.iter().try_fold(0usize, |acc, c| acc.checked_add(c.len())).ok_or(H2Error::FrameSizeError)
    }
    fn advance_data_chunks(chunks: &[&[u8]], ci: &mut usize, off: &mut usize, mut left: usize, mut emit: impl FnMut(&[u8]) -> Result<(), H2Error>) -> Result<(), H2Error> {
        while left > 0
            && let Some(slice) = chunks.get(*ci)
        {
            let rem = &slice[*off..];
            if !rem.is_empty() {
                let take = rem.len().min(left);
                emit(&rem[..take])?;
                (*off, left) = (*off + take, left - take);
            }
            if *off == slice.len() {
                (*ci, *off) = (*ci + 1, 0);
            }
        }
        Ok(())
    }
    fn write_data_slice_frame(hdr: &[u8; FRAME_HEADER_LEN], chunks: &[&[u8]], ci: &mut usize, off: &mut usize, chunk_len: usize, pad_len: u8, out: &mut dyn ByteSink) -> Result<(), H2Error> {
        let wire_len = Self::padded_wire_len(chunk_len, pad_len);
        if let Some(dst) = out.try_claim_slice(FRAME_HEADER_LEN + wire_len) {
            dst[..FRAME_HEADER_LEN].copy_from_slice(hdr);
            let mut pos = FRAME_HEADER_LEN;
            if pad_len > 0 {
                (dst[pos], pos) = (pad_len, pos + 1);
            }
            let _ = Self::advance_data_chunks(chunks, ci, off, chunk_len, |part| {
                dst[pos..pos + part.len()].copy_from_slice(part);
                pos += part.len();
                Ok(())
            });
            if pad_len > 0 {
                dst[pos..pos + pad_len as usize].fill(0);
            }
            return Ok(());
        }
        out.try_extend_from_slice(hdr)?;
        if pad_len > 0 {
            out.try_push(pad_len)?;
        }
        Self::advance_data_chunks(chunks, ci, off, chunk_len, |part| out.try_extend_from_slice(part).map_err(Into::into))?;
        if pad_len > 0 {
            out.try_extend_zeros(pad_len as usize)?;
        }
        Ok(())
    }
    #[inline(never)]
    fn write_data_slices(&mut self, stream_id: u32, slot: u32, chunks: &[&[u8]], total: usize, end_stream: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let (max_f, padded) = (self.effective_max_send_frame_size() as usize, self.config.outbound_padding != H2PaddingPolicy::Disabled);
        let avail_win = if padded { self.conn_send_window.min(self.streams.get_slot(slot).send_window).max(0) as usize } else { 0 };
        let saved_rng = if padded { self.cold.as_deref().map(|c| c.padding_rng_state) } else { None };
        out.reserve(total.max(1).div_ceil(max_f).saturating_mul(FRAME_HEADER_LEN).saturating_add(total));
        let mut total_flow_len = 0usize;
        let write_res = write_atomic(out, |out| -> Result<(), H2Error> {
            let (mut ci, mut off, mut rem_payload, mut rem_win, mut hdr) = (0usize, 0usize, total, avail_win, [0u8; FRAME_HEADER_LEN]);
            loop {
                let chunk_len = rem_payload.min(max_f);
                let pad_len = self.data_pad_len(padded, chunk_len, max_f, rem_win, rem_payload);
                let wire_len = Self::padded_wire_len(chunk_len, pad_len);
                let flags = if end_stream && chunk_len == rem_payload { FrameFlags::END_STREAM } else { 0 } | if pad_len > 0 { FrameFlags::PADDED } else { 0 };
                FrameHeader { length: wire_len as u32, frame_type: FrameType::Data, flags, stream_id }.encode(&mut hdr)?;
                Self::write_data_slice_frame(&hdr, chunks, &mut ci, &mut off, chunk_len, pad_len, out)?;
                (total_flow_len, rem_payload, rem_win) = (total_flow_len + wire_len, rem_payload - chunk_len, rem_win.saturating_sub(wire_len));
                if rem_payload == 0 {
                    return Ok(());
                }
            }
        });
        let written = write_res.inspect_err(|_| self.restore_padding_rng(saved_rng))?;
        self.finish_data_write(slot, total_flow_len, total, end_stream, true);
        Ok(written)
    }
    /// Encodes `DATA` frame(s) directly from a disjoint slice chain `chunks` up to peer `max_frame_size` without intermediate allocations, deducting connection & stream send windows.
    pub fn send_data_vectored(&mut self, stream_id: u32, chunks: &[&[u8]], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let total = Self::checked_chunks_len(chunks)?;
        let slot = self.check_send_data_slot(stream_id, total, end_stream)?;
        self.write_data_slices(stream_id, slot, chunks, total, end_stream, &mut as_dyn_sink(out))
    }
    /// Coalesced multistream `DATA` batch writer: pre-reserves `out` once and writes `(stream_id, data, end_stream)` items
    /// across multiple streams in a single pass, returning total wire bytes written. Each item is written transactionally via
    /// `send_data`; on error, earlier committed items remain written.
    pub fn send_data_batch(&mut self, items: &[(u32, &[u8], bool)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let out = &mut as_dyn_sink(out);
        let max_f = self.effective_max_send_frame_size() as usize;
        let est = items.iter().fold(0usize, |acc, &(_, d, _)| acc.saturating_add(d.len().max(1).div_ceil(max_f).saturating_mul(FRAME_HEADER_LEN)).saturating_add(d.len()));
        out.reserve(est);
        let mut written = 0usize;
        for &(stream_id, data, end_stream) in items {
            let slot = self.check_send_data_slot(stream_id, data.len(), end_stream)?;
            written += self.write_data_slices(stream_id, slot, &[data], data.len(), end_stream, out)?;
        }
        Ok(written)
    }
    /// Encodes as much of `chunks` as fits in available send windows without intermediate allocations, setting `END_STREAM` only when all bytes are sent and returning `(payload_bytes_sent, wire_bytes_written)`.
    #[inline(always)]
    pub fn send_data_vectored_partial(&mut self, stream_id: u32, chunks: &[&[u8]], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
        let total = Self::checked_chunks_len(chunks)?;
        self.send_data_slices_partial_dyn(stream_id, chunks, total, end_stream, &mut as_dyn_sink(out))
    }
    fn push_vectored_data_segments<'a>(&mut self, (stream_id, slot): (u32, u32), chunks: &[&'a [u8]], to_send: usize, end_stream: bool, reset_ping: bool, out: &mut Vec<FrameSegments<'a>>) -> Result<usize, H2Error> {
        let (max_f, padded) = (self.effective_max_send_frame_size() as usize, self.config.outbound_padding != H2PaddingPolicy::Disabled);
        let avail_win = self.conn_send_window.min(self.streams.get_slot(slot).send_window).max(0) as usize;
        let (start_len, saved_rng, mut item_flow, mut item_wire) = (out.len(), if padded { self.cold.as_deref().map(|c| c.padding_rng_state) } else { None }, 0usize, 0usize);
        let res: Result<(), H2Error> = (|| {
            if to_send == 0 {
                let pad_len = self.data_pad_len(padded, 0, max_f, avail_win, 0);
                let seg = encode_data_segments(stream_id, end_stream, &[], pad_len)?;
                (item_flow, item_wire) = (Self::padded_wire_len(0, pad_len), seg.wire_len());
                out.push(seg);
                return Ok(());
            }
            out.reserve(chunks.len().max(to_send.div_ceil(max_f)));
            let (mut rem_payload, mut rem_win) = (to_send, avail_win);
            for &chunk in chunks {
                if rem_payload == 0 {
                    break;
                }
                let mut slice = &chunk[..chunk.len().min(rem_payload)];
                while !slice.is_empty() {
                    let (part, rest) = slice.split_at(slice.len().min(max_f));
                    let pad_len = self.data_pad_len(padded, part.len(), max_f, rem_win, rem_payload);
                    let seg = encode_data_segments(stream_id, end_stream && part.len() == rem_payload, part, pad_len)?;
                    let flow = Self::padded_wire_len(part.len(), pad_len);
                    (item_flow, item_wire, rem_payload, rem_win, slice) = (item_flow + flow, item_wire + seg.wire_len(), rem_payload - part.len(), rem_win.saturating_sub(flow), rest);
                    out.push(seg);
                }
            }
            Ok(())
        })();
        if let Err(e) = res {
            out.truncate(start_len);
            self.restore_padding_rng(saved_rng);
            return Err(e);
        }
        self.finish_data_write(slot, item_flow, to_send, end_stream, reset_ping);
        Ok(item_wire)
    }
    /// Zero-copy vectored `DATA` encoder for `chunks`: appends [`FrameSegments`] borrowing payload slices directly, respecting `max_frame_size`, send windows, and padding policy.
    ///
    /// Returns total wire bytes queued in `out`; on error, `out` is rolled back cleanly.
    pub fn send_data_vectored_segments<'a>(&mut self, stream_id: u32, chunks: &[&'a [u8]], end_stream: bool, out: &mut Vec<FrameSegments<'a>>) -> Result<usize, H2Error> {
        let total = Self::checked_chunks_len(chunks)?;
        let slot = self.check_send_data_slot(stream_id, total, end_stream)?;
        self.push_vectored_data_segments((stream_id, slot), chunks, total, end_stream, true, out)
    }
    /// Zero-copy partial vectored `DATA` encoder for a disjoint slice chain `chunks`: appends [`FrameSegments`] for as many
    /// payload bytes as fit in available send windows without copying payload bytes, setting `END_STREAM` only when all
    /// payload bytes are sent and returning `(payload_bytes_sent, wire_bytes_queued)`.
    pub fn send_data_vectored_segments_partial<'a>(&mut self, stream_id: u32, chunks: &[&'a [u8]], end_stream: bool, out: &mut Vec<FrameSegments<'a>>) -> Result<(usize, usize), H2Error> {
        let total = Self::checked_chunks_len(chunks)?;
        let Some((slot, n, end)) = self.partial_data_plan(stream_id, total, end_stream)? else { return Ok((0, 0)) };
        Ok((n, self.push_vectored_data_segments((stream_id, slot), if n == 0 { &[] } else { chunks }, n, end, true, out)?))
    }
    fn finish_data_segments<'a>(&mut self, stream_id: u32, slot: u32, data: &'a [u8], end_stream: bool, max_f: usize, avail_win: usize) -> Result<FrameSegments<'a>, H2Error> {
        let padded = self.config.outbound_padding != H2PaddingPolicy::Disabled;
        let pad_len = self.data_pad_len(padded, data.len(), max_f, avail_win, data.len());
        let flow_len = Self::padded_wire_len(data.len(), pad_len);
        let segs = encode_data_segments(stream_id, end_stream, data, pad_len)?;
        self.finish_data_write(slot, flow_len, data.len(), end_stream, true);
        Ok(segs)
    }
    /// Encodes a single zero-copy vectored `DATA` frame as [`FrameSegments`] without copying `data` into a flat buffer, deducting connection and stream send windows.
    ///
    /// Returns [`H2Error::FrameSizeError`] if `data.len()` exceeds the peer's `max_frame_size`, or use [`Self::send_data_segments_partial`] to send up to the available frame/window budget.
    pub fn send_data_segments<'a>(&mut self, stream_id: u32, data: &'a [u8], end_stream: bool) -> Result<FrameSegments<'a>, H2Error> {
        let max_f = self.effective_max_send_frame_size() as usize;
        ensure!(data.len() <= max_f, H2Error::FrameSizeError);
        let slot = self.check_send_data_slot(stream_id, data.len(), end_stream)?;
        let avail_win = self.conn_send_window.min(self.streams.get_slot(slot).send_window).max(0) as usize;
        self.finish_data_segments(stream_id, slot, data, end_stream, max_f, avail_win)
    }
    /// Encodes up to one zero-copy vectored `DATA` frame as [`FrameSegments`] within the peer's `max_frame_size` and available send windows, returning `(segments, payload_bytes_sent)`.
    ///
    /// When `data` is non-empty and the available send window is zero, returns `Ok((FrameSegments::empty(), 0))` (matching [`Self::send_data_partial`]) so callers can handle zero-window backpressure without erroring.
    pub fn send_data_segments_partial<'a>(&mut self, stream_id: u32, data: &'a [u8], end_stream: bool) -> Result<(FrameSegments<'a>, usize), H2Error> {
        let (slot, avail_win) = self.prepare_partial_data(stream_id, data.len(), end_stream)?;
        if !data.is_empty() && avail_win == 0 {
            return Ok((FrameSegments::empty(), 0));
        }
        let max_f = self.effective_max_send_frame_size() as usize;
        let send_len = data.len().min(max_f).min(avail_win);
        Ok((self.finish_data_segments(stream_id, slot, &data[..send_len], end_stream && send_len == data.len(), max_f, avail_win)?, send_len))
    }
    /// Zero-copy coalesced multistream `DATA` batch encoder: appends [`FrameSegments`] per `(stream_id, data, end_stream)` item into `out`, respecting `max_frame_size`, send windows, and padding policy.
    ///
    /// Pair with `FrameSegments::write_batch_vectored_all` (`std`) or [`FrameSegments::for_each_batch_slice`] (`#![no_std]`). Returns wire bytes queued; on error, earlier committed items remain in `out`.
    pub fn send_data_batch_segments<'a>(&mut self, items: &[(u32, &'a [u8], bool)], out: &mut Vec<FrameSegments<'a>>) -> Result<usize, H2Error> {
        let max_f = self.effective_max_send_frame_size() as usize;
        let est_frames: usize = items.iter().map(|&(_, d, _)| if d.is_empty() { 1 } else { d.len().div_ceil(max_f) }).sum();
        out.reserve(est_frames);
        let mut total_wire = 0usize;
        for &(stream_id, data, end_stream) in items {
            let slot = self.check_send_data_slot(stream_id, data.len(), end_stream)?;
            total_wire += self.push_vectored_data_segments((stream_id, slot), &[data], data.len(), end_stream, total_wire == 0, out)?;
        }
        Ok(total_wire)
    }
    fn send_capsule_parts(&mut self, stream_id: u32, prefix: &[u8], body: &[u8], end_stream: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let total = prefix.len().checked_add(body.len()).ok_or(H2Error::CapsuleError)?;
        let slot = self.check_send_data_slot(stream_id, total, end_stream)?;
        self.write_data_slices(stream_id, slot, &[prefix, body], total, end_stream, out)
    }
    /// Encodes an RFC 9297 [`Capsule`] directly as `DATA` frame(s) on an active Extended CONNECT `stream_id` with zero intermediate heap allocations.
    pub fn send_capsule(&mut self, stream_id: u32, capsule: &Capsule<'_>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.is_extended_connect_stream(stream_id), H2Error::CapsuleError);
        let (payload, mut hdr) = (capsule.payload(), [0u8; 16]);
        let hdr_len = marbhttp_header_secure::capsule::encode_raw_capsule_header(capsule.capsule_type(), payload.len() as u64, &mut hdr).map_err(|_| H2Error::CapsuleError)?;
        self.send_capsule_parts(stream_id, &hdr[..hdr_len], payload, end_stream, &mut as_dyn_sink(out))
    }
    /// Zero-copy partial-window multistream `DATA` batch encoder: encodes as many bytes per `(stream_id, data, end_stream)` as send windows allow into `out` and records bytes sent per item in `sent_lens`.
    ///
    /// Returns total wire bytes queued into `out`. Items blocked by zero window emit no segments and record `0` in `sent_lens`.
    pub fn send_data_batch_segments_partial<'a>(&mut self, items: &[(u32, &'a [u8], bool)], out: &mut Vec<FrameSegments<'a>>, mut sent_lens: Option<&mut [usize]>) -> Result<usize, H2Error> {
        let mut total_wire = 0usize;
        for (idx, &(sid, data, end_stream)) in items.iter().enumerate() {
            let (item_sent, wire) = self.send_data_vectored_segments_partial(sid, &[data], end_stream, out)?;
            total_wire += wire;
            if let Some(slot) = sent_lens.as_deref_mut().and_then(|l| l.get_mut(idx)) {
                *slot = item_sent;
            }
        }
        Ok(total_wire)
    }
    fn with_prefixed_pairs<R>(base: &[(&[u8], &[u8])], extra: &[(&[u8], &[u8])], f: impl FnOnce(&[(&[u8], &[u8])]) -> R) -> R {
        if extra.is_empty() {
            return f(base);
        }
        let total = base.len() + extra.len();
        if total <= 16 {
            let mut stack = [(b"".as_slice(), b"".as_slice()); 16];
            stack[..base.len()].copy_from_slice(base);
            stack[base.len()..total].copy_from_slice(extra);
            return f(&stack[..total]);
        }
        let mut hdrs = Vec::with_capacity(total);
        hdrs.extend_from_slice(base);
        hdrs.extend_from_slice(extra);
        f(&hdrs)
    }
    /// Encodes a client WebTransport-over-HTTP/2 Extended `CONNECT` request (`:protocol = webtransport`, `:scheme` in `https`/`http`) into `out`, returning the allocated stream ID.
    pub fn send_webtransport_request(&mut self, scheme: &[u8], authority: &[u8], path: &[u8], extra_headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client && self.webtransport_negotiated(), H2Error::ProtocolError);
        ensure!(matches!(scheme, b"https" | b"http"), H2Error::InvalidPseudoHeader);
        let base = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", crate::webtransport::PROTOCOL_WEBTRANSPORT), (b":scheme", scheme), (b":authority", authority), (b":path", path)];
        Self::with_prefixed_pairs(&base, extra_headers, |pairs| self.send_request_inner(false, &mut as_dyn_sink(out), OutboundHeaders::Pairs(pairs)))
    }
    /// Encodes a server `200` response accepting a WebTransport-over-HTTP/2 Extended `CONNECT` request on `stream_id` into `out`.
    pub fn accept_webtransport_request(&mut self, stream_id: u32, extra_headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server && self.webtransport_negotiated() && self.is_wt_session_stream(stream_id), H2Error::ProtocolError);
        Self::with_prefixed_pairs(&[(b":status", b"200")], extra_headers, |pairs| self.send_response_inner(stream_id, false, &mut as_dyn_sink(out), OutboundHeaders::Pairs(pairs)))
    }
    /// Encodes a WebTransport-over-HTTP/2 [`crate::webtransport::WtCapsule`] as `DATA` frame(s) on an active Extended CONNECT `stream_id` with zero heap allocation.
    pub fn send_wt_capsule(&mut self, stream_id: u32, capsule: &crate::webtransport::WtCapsule<'_>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.is_wt_session_stream(stream_id), H2Error::CapsuleError);
        let mut prefix = [0u8; 32];
        let (plen, body) = crate::webtransport::encode_wt_capsule_parts(capsule, &mut prefix)?;
        self.send_capsule_parts(stream_id, &prefix[..plen], body, end_stream, &mut as_dyn_sink(out))
    }
}
