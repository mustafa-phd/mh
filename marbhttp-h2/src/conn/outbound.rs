//! Outbound HTTP/2 frame encoding, transactional HPACK emission, Server Push (`PUSH_PROMISE`), flow-control window deduction, and RFC 9297 capsule emission.

use super::{is_builtin_frame_type, H2Connection, H2PaddingPolicy, H2Role, StreamState, FLAG_METHOD_MASK, F_HAS_REM_MAX_HDR_LIST, GOAWAY_NONE};
use crate::{
    error::{ErrorCode, H2Error},
    frame::{encode_data_segments, encode_frame, write_client_preface, Capsule, Frame, FrameFlags, FrameHeader, FrameSegments, FrameType, StreamPriority, FRAME_HEADER_LEN, MAX_WINDOW_SIZE, STREAM_ID_MASK},
    hpack::{HpackEncoder, IndexingMode, DEFAULT_HEADER_TABLE_SIZE},
    outbound::{write_header_frames, write_push_promise_frames, H2OutboundKind, H2OutboundMeta, H2OutboundValidator, OutboundEncoder, OutboundHeaders},
    sched::{StreamInit, QUEUE_READY, QUEUE_WRITABLE},
    validate::RequestMethod,
};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, build_request_head_prefix, expected_response_body_len, format_status_bytes, response_head_prefix, write_atomic, RequestHeadPrefix},
    ByteSink,
};

macro_rules! h2_encode_aliases { ($($alias:ident($($arg:ident : $ty:ty),*) -> $target:ident, $doc:literal;)*) => { $(#[doc = $doc] #[inline] pub fn $alias(&mut self, $($arg: $ty,)* out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> { self.$target($($arg,)* out) })* }; }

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
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        self.send_request_inner(end_stream, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }

    /// Encodes a client request from a [`marbhttp_header_secure::RequestHead`] into `out`, returning the allocated odd stream ID.
    #[inline(always)]
    pub fn send_request_head(&mut self, head: &marbhttp_header_secure::RequestHead, scheme: &[u8], authority: Option<&[u8]>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        self.send_request_head_dyn(head, scheme, authority, end_stream, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_request_head_dyn(&mut self, head: &marbhttp_header_secure::RequestHead, scheme: &[u8], authority: Option<&[u8]>, end_stream: bool, out: &mut dyn ByteSink) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        let pre: RequestHeadPrefix<'_> = build_request_head_prefix(head, scheme, authority, false);
        self.send_request_inner(end_stream, out, OutboundHeaders::Head { prefix: pre.as_slice(), headers: head.headers(), skip_host: pre.skip_host, skip_protocol: pre.skip_protocol })
    }

    /// Encodes an RFC 8441 Extended `CONNECT` client request from explicit pseudo-headers and a [`marbhttp_header_secure::HeaderMap`] into `out`, returning the allocated odd stream ID.
    #[inline(always)]
    pub fn send_extended_connect_head(
        &mut self, protocol: &[u8], (scheme, authority, path): (&[u8], &[u8], &[u8]), headers: &marbhttp_header_secure::HeaderMap, end_stream: bool, out: &mut (impl ByteSink + ?Sized),
    ) -> Result<u32, H2Error> {
        self.send_extended_connect_head_dyn(protocol, (scheme, authority, path), headers, end_stream, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_extended_connect_head_dyn(
        &mut self, protocol: &[u8], (scheme, authority, path): (&[u8], &[u8], &[u8]), headers: &marbhttp_header_secure::HeaderMap, end_stream: bool, out: &mut dyn ByteSink,
    ) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        let pre = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", protocol), (b":scheme", scheme), (b":authority", authority), (b":path", path)];
        self.send_request_inner(end_stream, out, OutboundHeaders::Head { prefix: &pre, headers, skip_host: true, skip_protocol: false })
    }

    /// Encodes a client request with per-header [`IndexingMode`] control into `out`.
    #[inline(always)]
    pub fn send_request_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client, H2Error::ProtocolError);
        self.send_request_inner(end_stream, &mut as_dyn_sink(out), OutboundHeaders::Modes(headers))
    }

    /// Encodes an RFC 9113 §8.4 `PUSH_PROMISE` (+ `CONTINUATION` if needed) associated with active client stream `stream_id`, returning the allocated even promised stream ID (server role only, requires `enable_push` locally and from peer).
    #[inline(always)]
    pub fn send_push_promise(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Server && self.config.enable_push && self.peer_enable_push(), H2Error::ProtocolError);
        self.send_push_promise_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }

    /// Encodes an RFC 9113 §8.4 `PUSH_PROMISE` with per-header [`IndexingMode`] control into `out`, returning the allocated even promised stream ID.
    #[inline(always)]
    pub fn send_push_promise_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Server && self.config.enable_push && self.peer_enable_push(), H2Error::ProtocolError);
        self.send_push_promise_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Modes(headers))
    }

    #[inline]
    fn open_reserved_local_slot(&mut self, slot: u32) {
        let (remote_iws, local_iws) = (self.remote_initial_window_size, self.active_initial_window_size());
        let e = self.streams.get_slot_mut(slot);
        let delta = (remote_iws as i64) - (e.recv_window as i64);
        e.send_window = ((e.send_window as i64) + delta) as i32;
        e.recv_window = local_iws as i32;
        e.state = StreamState::HalfClosedRemote;
        self.dec_reserved_stream(false);
        self.cold_mut().local_open_streams += 1;
        self.queues.on_reserved_local_opened_slot(&mut self.streams, slot);
    }

    fn send_informational_response_inner(&mut self, stream_id: u32, out: &mut dyn ByteSink, headers: OutboundHeaders<'_>) -> Result<usize, H2Error> {
        let (_, _, w) = self.validate_and_write_headers(stream_id, false, H2OutboundKind::Response { informational: true, is_connect: false }, headers, OutboundPrecond::InfoResponse { stream_id }, out)?;
        if let Some(slot) = self.streams.slot_of(stream_id)
            && self.streams.get_slot(slot).state == StreamState::ReservedLocal
        {
            self.open_reserved_local_slot(slot);
        }
        Ok(w)
    }

    /// Encodes a server `1xx` informational response into `out`.
    #[inline(always)]
    pub fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        self.send_informational_response_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }

    /// Encodes a server final response (`HEADERS` + `CONTINUATION`) into `out`.
    #[inline(always)]
    pub fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        self.send_response_inner(stream_id, end_stream, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }

    /// Encodes an RFC 8470 §5.2 `425 Too Early` final response (`:status: 425`, `content-length: 0`, `END_STREAM`) into `out`.
    #[inline(always)]
    pub fn send_too_early(&mut self, stream_id: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_response(stream_id, &marbhttp_header_secure::early_data::TOO_EARLY_H2_H3_HEADERS, true, out)
    }
    /// Encodes a server response from a [`marbhttp_header_secure::ResponseHead`] into `out`.
    #[inline(always)]
    pub fn send_response_head(&mut self, stream_id: u32, head: &marbhttp_header_secure::ResponseHead, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_response_head_dyn(stream_id, head, end_stream, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_response_head_dyn(&mut self, stream_id: u32, head: &marbhttp_header_secure::ResponseHead, end_stream: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let st = head.status();
        let sb = format_status_bytes(st);
        let pre = response_head_prefix(&sb);
        let hdrs = OutboundHeaders::Head { prefix: &pre, headers: head.headers(), skip_host: false, skip_protocol: false };
        if st < 200 {
            ensure!(!end_stream, H2Error::ProtocolError);
            self.send_informational_response_inner(stream_id, out, hdrs)
        } else {
            self.send_response_inner(stream_id, end_stream, out, hdrs)
        }
    }

    /// Encodes a server final response with per-header [`IndexingMode`] control into `out`.
    #[inline(always)]
    pub fn send_response_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        self.send_response_inner(stream_id, end_stream, &mut as_dyn_sink(out), OutboundHeaders::Modes(headers))
    }

    /// Encodes trailing `HEADERS` (`END_STREAM`) into `out`.
    #[inline(always)]
    pub fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Pairs(headers))
    }
    /// Encodes trailing `HEADERS` with per-header [`IndexingMode`] control into `out`.
    #[inline(always)]
    pub fn send_trailers_with_modes(&mut self, stream_id: u32, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Modes(headers))
    }

    /// Encodes trailing `HEADERS` (`END_STREAM`) from a typed [`marbhttp_header_secure::HeaderMap`] into `out`, normalizing mixed-case header names to lowercase and preserving sensitive entries as HPACK never-indexed (`0x10`) literals while enforcing RFC 9113 trailer prohibitions.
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
    #[inline(always)]
    pub fn send_trailers_map(&mut self, stream_id: u32, headers: &marbhttp_header_secure::HeaderMap, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_trailers_inner(stream_id, &mut as_dyn_sink(out), OutboundHeaders::Head { prefix: &[], headers, skip_host: false, skip_protocol: false })
    }

    /// Encodes a `PING` or `PING ACK` frame into `out`.
    pub fn send_ping(&mut self, opaque_data: [u8; 8], ack: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        encode_frame(&Frame::Ping { ack, opaque_data }, out)
    }

    #[inline]
    pub(crate) fn apply_recv_window_inc(&mut self, stream_id: u32, increment: u32) {
        if stream_id == 0 {
            self.conn_recv_window += increment as i32;
            self.replenish_data_frame_overhead(increment);
            let (new_win, cur_active) = (self.conn_recv_window.max(0) as u32, self.active_conn_recv_window());
            if new_win > cur_active || self.cold.is_some() {
                let c = self.cold_mut();
                c.pending_conn_release = c.pending_conn_release.saturating_sub(increment);
                c.active_conn_recv_window = cur_active.max(new_win);
            }
        } else {
            let local_iws = self.active_initial_window_size();
            if let Some(e) = self.streams.get_mut(stream_id) {
                let mut delta = 0i64;
                if e.state == StreamState::ReservedRemote {
                    delta = (local_iws as i64) - (e.send_window as i64);
                    e.recv_window = ((e.recv_window as i64) + delta + (increment as i64)) as i32;
                    e.send_window = local_iws as i32;
                } else {
                    e.recv_window += increment as i32;
                }
                if let Some(pr) = self.cold.as_deref_mut().and_then(|c| c.stream_pending_release.get_mut(stream_id as u64)) {
                    *pr = pr.saturating_sub(increment);
                }
                let new_win = e.recv_window.max(0) as u32;
                if let Some(w) = self.cold.as_deref_mut().and_then(|c| c.stream_recv_windows.get_mut(stream_id as u64)) {
                    if delta != 0 {
                        w.active = ((w.active as i64) + delta).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
                    }
                    w.active = w.active.max(new_win);
                }
            }
        }
    }

    #[inline]
    pub(crate) fn validate_recv_window_inc(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        let cur = if stream_id == 0 {
            self.conn_recv_window
        } else {
            let local_iws = self.active_initial_window_size();
            let e = self.active_stream_mut(stream_id)?;
            ensure!(e.state != StreamState::ReservedLocal, H2Error::ProtocolError);
            if e.state == StreamState::ReservedRemote {
                let eff = (e.recv_window as i64) + ((local_iws as i64) - (e.send_window as i64));
                ensure!((i32::MIN as i64..=MAX_WINDOW_SIZE as i64).contains(&eff), H2Error::WindowOverflow);
                eff as i32
            } else {
                e.recv_window
            }
        };
        crate::lifecycle::validate_window_inc(cur, increment)
    }

    /// Transactionally replenishes the connection or stream receive window and encodes `WINDOW_UPDATE` into `out`.
    #[inline(always)]
    pub fn send_window_update(&mut self, stream_id: u32, increment: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_window_update_dyn(stream_id, increment, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_window_update_dyn(&mut self, stream_id: u32, increment: u32, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        self.validate_recv_window_inc(stream_id, increment)?;
        let w = encode_frame(&Frame::WindowUpdate { stream_id, increment }, out)?;
        self.apply_recv_window_inc(stream_id, increment);
        Ok(w)
    }
    /// Resets `stream_id`, records it in the local-reset grace window, and encodes `RST_STREAM` into `out`.
    #[inline(always)]
    pub fn send_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_rst_stream_dyn(stream_id, error_code, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_rst_stream_dyn(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(stream_id != 0 && self.is_known_stream(stream_id), H2Error::ProtocolError);
        let w = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
        self.remove_stream(stream_id);
        self.record_reset(stream_id, true);
        Ok(w)
    }

    /// Records `last_stream_id` and encodes a `GOAWAY` frame into `out`.
    #[inline(always)]
    pub fn send_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_goaway_dyn(last_stream_id, error_code, debug_data, &mut as_dyn_sink(out))
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn record_local_goaway(&mut self, last_stream_id: u32) {
        self.local_goaway_last_stream_id = last_stream_id + 1;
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
    #[inline(always)]
    pub fn send_priority_update(&mut self, prioritized_element_id: u32, priority_field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_priority_update_dyn(false, prioritized_element_id, priority_field_value, &mut as_dyn_sink(out))
    }

    /// Encodes an RFC 9218 `PRIORITY_UPDATE` frame (`0x11`) for a pushed stream into `out` (client role only).
    #[inline(always)]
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
    #[inline(always)]
    pub fn send_altsvc(&mut self, stream_id: u32, origin: &[u8], field_value: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_altsvc_dyn(stream_id, origin, field_value, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_altsvc_dyn(&mut self, stream_id: u32, origin: &[u8], field_value: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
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
    #[inline(always)]
    pub fn send_origin(&mut self, origins: &[&[u8]], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_origin_dyn(origins, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_origin_dyn(&mut self, origins: &[&[u8]], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
        let plen = marbhttp_header_secure::origin::payload_len(origins).map_err(|_| H2Error::FrameSizeError)?;
        ensure!(plen <= self.effective_max_send_frame_size() as usize, H2Error::FrameSizeError);
        out.reserve(FRAME_HEADER_LEN + plen);
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        FrameHeader { length: plen as u32, frame_type: FrameType::Origin, flags: 0, stream_id: 0 }.encode(&mut hdr)?;
        write_atomic(out, |out| -> Result<(), H2Error> {
            out.try_extend_from_slice(&hdr)?;
            marbhttp_header_secure::origin::encode_payload_into(origins, out).map_err(|e| match e {
                marbhttp_header_secure::origin::OriginEncodeError::SinkOverflow => H2Error::from(marbhttp_header_secure::SinkOverflow),
                _ => H2Error::FrameSizeError,
            })?;
            Ok(())
        })
    }

    /// Encodes a validated HTTP/2 extension frame into `out`, rejecting core RFC 9113 (`0x00..=0x09`) and built-in handled (`0x0a`, `0x0c`, `0x10`, `0x11`) frame types and enforcing `STREAM_ID_MASK` and `remote_max_frame_size`.
    #[inline(always)]
    pub fn send_extension_frame(&mut self, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_extension_frame_dyn(frame_type, flags, stream_id, payload, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_extension_frame_dyn(&mut self, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(!is_builtin_frame_type(frame_type), H2Error::ProtocolError);
        ensure!(stream_id <= STREAM_ID_MASK, H2Error::InvalidStreamId);
        ensure!(payload.len() <= self.effective_max_send_frame_size() as usize, H2Error::FrameSizeError);
        encode_frame(&Frame::Unknown { header: FrameHeader { length: payload.len() as u32, frame_type: FrameType::from_u8(frame_type), flags, stream_id }, payload }, out)
    }

    h2_encode_aliases! {
        encode_origin(origins: &[&[u8]]) -> send_origin, "Alias for [`Self::send_origin`] matching `marbhttp-h3::H3Connection::encode_origin`.";
        encode_data(stream_id: u32, data: &[u8], end_stream: bool) -> send_data, "Encodes `DATA` frame(s) into `out` (alias for [`Self::send_data`] matching `marbhttp-h3::H3Connection::encode_data`).";
        encode_trailers(stream_id: u32, headers: &[(&[u8], &[u8])]) -> send_trailers, "Encodes trailing `HEADERS` into `out` (alias for [`Self::send_trailers`] matching `marbhttp-h3::H3Connection::encode_trailers`).";
        encode_trailers_map(stream_id: u32, headers: &marbhttp_header_secure::HeaderMap) -> send_trailers_map, "Encodes trailing `HEADERS` from a typed [`marbhttp_header_secure::HeaderMap`] into `out` (alias for [`Self::send_trailers_map`]).";
        encode_goaway(last_stream_id: u32, error_code: ErrorCode, debug_data: &[u8]) -> send_goaway, "Records `last_stream_id` and encodes a `GOAWAY` frame into `out` (alias for [`Self::send_goaway`] matching `marbhttp-h3::H3Connection::encode_goaway`).";
        encode_priority_update(prioritized_element_id: u32, priority_field_value: &[u8]) -> send_priority_update, "Encodes an RFC 9218 `PRIORITY_UPDATE` frame into `out` (alias for [`Self::send_priority_update`] matching `marbhttp-h3::H3Connection::encode_priority_update`).";
    }

    #[inline]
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
                if let Some(f) = pfin
                    && f != m
                {
                    hpack.queue_size_update(f as usize);
                }
            }
            Box::new(OutboundEncoder { hpack, buf: Vec::new() })
        })
    }

    #[inline]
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

    #[inline]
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
                ensure!(matches!(assoc.state, StreamState::Open | StreamState::HalfClosedRemote) && !assoc.is_pushed(), H2Error::ProtocolError);
                ensure!(self.reserved_local_streams() < self.config.max_local_concurrent_streams, H2Error::MaxConcurrentStreamsExceeded);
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
                self.finish_stream_out_body(slot, sid)?;
                Ok(None)
            }
        }
    }

    #[inline(always)]
    fn mark_ping_strikes_reset(&mut self) {
        if let Some(tm) = self.timers_mut_existing() {
            tm.reset_ping_strikes = true;
        }
    }

    #[inline(always)]
    fn write_single_headers_frame(stream_id: u32, end_stream: bool, buf: &mut [u8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        FrameHeader { length: (buf.len() - FRAME_HEADER_LEN) as u32, frame_type: FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode(&mut hdr)?;
        buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        out.try_extend_from_slice(buf).map_err(H2Error::from)?;
        Ok(buf.len())
    }

    #[inline]
    fn header_pad_len(&mut self, block_len: usize, fixed_prefix: usize, max_f: u32) -> u8 {
        if self.config.outbound_padding == H2PaddingPolicy::Disabled {
            return 0;
        }
        let max_body = (max_f as usize).saturating_sub(fixed_prefix);
        let payload_len = fixed_prefix + block_len.min(max_body);
        self.select_pad_len(payload_len, max_body)
    }
    #[inline(always)]
    fn restore_padding_rng(&mut self, saved_rng: Option<u64>) {
        if let (Some(c), Some(r)) = (self.cold.as_deref_mut(), saved_rng) {
            c.padding_rng_state = r;
        }
    }

    #[inline(always)]
    fn write_buf_headers_frame(&mut self, stream_id: u32, end_stream: bool, plen: usize, pad_len: u8, max_f: u32, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let ob = self.ensure_outbound();
        if pad_len == 0 && plen <= max_f as usize {
            Self::write_single_headers_frame(stream_id, end_stream, &mut ob.buf, out)
        } else {
            write_header_frames(stream_id, end_stream, &ob.buf[FRAME_HEADER_LEN..], max_f, pad_len, out)
        }
    }

    #[inline(never)]
    fn validate_and_write_headers<'a>(
        &mut self, stream_id: u32, end_stream: bool, kind: H2OutboundKind, headers: OutboundHeaders<'a>, precond: OutboundPrecond, out: &mut dyn ByteSink,
    ) -> Result<(H2OutboundMeta, Option<u64>, usize), H2Error> {
        let crumble = self.config.crumble_cookies;
        let (max_f, max_list, sec_cfg) = (self.effective_max_send_frame_size(), self.has_flag(F_HAS_REM_MAX_HDR_LIST).then_some(self.remote_max_header_list_size), self.config.header_security);
        let (had_outbound, (saved_min, saved_fin), saved_rng) =
            (self.outbound.is_some(), self.cold.as_deref().map_or((None, None), |c| (c.outbound_pending_min, c.outbound_pending_final)), self.cold.as_deref().map(|c| c.padding_rng_state));
        let mut val = H2OutboundValidator::new(kind, max_list, &sec_cfg);
        let ob = self.ensure_outbound();
        ob.buf.clear();
        ob.buf.extend_from_slice(&[0u8; FRAME_HEADER_LEN]);
        let res = ob.hpack.encode_validated_deferred(headers, &mut val, crumble, &mut ob.buf).and_then(|log| {
            let meta = val.finish()?;
            let extra = self.check_outbound_precond(precond, meta)?;
            let plen = self.outbound.as_deref().map_or(0, |o| o.buf.len() - FRAME_HEADER_LEN);
            let fixed_prefix = if matches!(precond, OutboundPrecond::PushPromise { .. }) { 4 } else { 0 };
            let pad_len = self.header_pad_len(plen, fixed_prefix, max_f);
            let w = if let OutboundPrecond::PushPromise { assoc_sid, promised_sid } = precond {
                write_push_promise_frames(assoc_sid, promised_sid, &self.ensure_outbound().buf[FRAME_HEADER_LEN..], max_f, pad_len, out)?
            } else {
                self.write_buf_headers_frame(stream_id, end_stream, plen, pad_len, max_f, out)?
            };
            let ob = self.ensure_outbound();
            ob.hpack.commit_tx_log(&log);
            ob.hpack.commit_pending_size_updates();
            self.mark_ping_strikes_reset();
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
        let sid = self.next_local_stream_id();
        let (meta, _, _) =
            self.validate_and_write_headers(sid, end_stream, H2OutboundKind::Request { allow_connect_proto: self.remote_enable_connect_protocol() }, headers, OutboundPrecond::Request { sid, end_stream }, out)?;
        self.last_local_stream_id = sid;
        let priority = meta.priority.apply(StreamPriority::DEFAULT);
        self.insert_stream(
            sid,
            StreamInit {
                state: if end_stream { StreamState::HalfClosedLocal } else { StreamState::Open },
                expected: None,
                out_expected: meta.content_length,
                headers_received: false,
                local_headers_sent: true,
                method: meta.method,
                priority,
            },
        )?;
        if meta.is_ext_connect
            && let Some(e) = self.streams.get_mut(sid)
        {
            e.set_flag(crate::sched::FLAG_EXT_CONNECT, true);
        }
        Ok(sid)
    }

    fn send_push_promise_inner(&mut self, assoc_sid: u32, out: &mut dyn ByteSink, headers: OutboundHeaders<'_>) -> Result<u32, H2Error> {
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
        let slot_res = self.writable_stream_slot(stream_id, false).map(|s| (s, self.streams.get_slot(s).request_method()));
        let is_c = matches!(slot_res, Ok((_, RequestMethod::Connect)));
        let (meta, expected, w) =
            self.validate_and_write_headers(stream_id, end_stream, H2OutboundKind::Response { informational: false, is_connect: is_c }, headers, OutboundPrecond::FinalResponse { slot_res, end_stream }, out)?;
        let (slot, _) = slot_res?;
        self.set_stream_out_body_expected(slot, stream_id, expected);
        let e = self.streams.get_slot_mut(slot);
        e.set_flag(crate::sched::FLAG_LOCAL_HDRS_SENT, true);
        if meta.status >= 300 && e.request_method() == RequestMethod::Connect {
            e.flags &= !FLAG_METHOD_MASK;
            e.set_flag(crate::sched::FLAG_EXT_CONNECT, false);
        }
        if e.state == StreamState::ReservedLocal {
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

    #[inline]
    fn finish_data_write_core(&mut self, slot: u32, flow_len: usize, body_len: usize, end_stream: bool) {
        if flow_len > 0 {
            let flow = flow_len as i32;
            self.conn_send_window -= flow;
            let e = self.streams.get_slot_mut(slot);
            e.send_window -= flow;
            let (sid, b, dep, inc) = (e.sid, e.prio_bucket(), e.send_window <= 0, e.priority().incremental);
            if body_len > 0 {
                self.advance_stream_out_body(slot, sid, body_len);
            }
            if !end_stream {
                let e = self.streams.get_slot(slot);
                let (rw, rr) = (inc && self.queues.slot_has_next::<QUEUE_WRITABLE>(slot) && e.is_linked(QUEUE_WRITABLE), inc && self.queues.slot_has_next::<QUEUE_READY>(slot) && e.is_linked(QUEUE_READY));
                self.queues.on_data_sent_slot(&mut self.streams, slot, b, dep, rw, rr);
            }
        }
        if end_stream {
            self.close_stream_side_slot(slot, StreamState::HalfClosedRemote, StreamState::HalfClosedLocal);
        }
    }

    #[inline]
    fn finish_data_write(&mut self, slot: u32, flow_len: usize, body_len: usize, end_stream: bool) {
        self.mark_ping_strikes_reset();
        self.finish_data_write_core(slot, flow_len, body_len, end_stream);
    }
    #[inline]
    fn write_data_parts(&mut self, stream_id: u32, slot: u32, p0: &[u8], p1: &[u8], end_stream: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let total = p0.len().checked_add(p1.len()).ok_or(H2Error::FrameSizeError)?;
        self.write_data_slices(stream_id, slot, &[p0, p1], total, end_stream, out)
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
        self.send_data_dyn(stream_id, data, end_stream, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_data_dyn(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let slot = self.check_send_data_slot(stream_id, data.len(), end_stream)?;
        self.write_data_parts(stream_id, slot, data, &[], end_stream, out)
    }
    #[inline]
    fn prepare_partial_data(&self, stream_id: u32, total: usize, end_stream: bool) -> Result<(u32, usize), H2Error> {
        let slot = self.writable_stream_slot(stream_id, true)?;
        let send_win = self.streams.get_slot(slot).send_window;
        self.check_stream_out_body(slot, stream_id, total, end_stream)?;
        Ok((slot, self.conn_send_window.min(send_win).max(0) as usize))
    }

    #[inline(never)]
    fn send_data_slices_partial_dyn(&mut self, stream_id: u32, chunks: &[&[u8]], total: usize, end_stream: bool, out: &mut dyn ByteSink) -> Result<(usize, usize), H2Error> {
        let (slot, avail) = self.prepare_partial_data(stream_id, total, end_stream)?;
        if total == 0 {
            return self.write_data_slices(stream_id, slot, &[], 0, end_stream, out).map(|w| (0, w));
        }
        if avail == 0 {
            return Ok((0, 0));
        }
        let n = total.min(avail);
        Ok((n, self.write_data_slices(stream_id, slot, chunks, n, end_stream && n == total, out)?))
    }

    /// Encodes as much of `data` as fits in available send windows, returning `(payload_bytes_sent, wire_bytes_written)`.
    #[inline(always)]
    pub fn send_data_partial(&mut self, stream_id: u32, data: &[u8], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<(usize, usize), H2Error> {
        self.send_data_slices_partial_dyn(stream_id, &[data], data.len(), end_stream, &mut as_dyn_sink(out))
    }

    #[inline]
    fn checked_chunks_len(chunks: &[&[u8]]) -> Result<usize, H2Error> {
        chunks.iter().try_fold(0usize, |acc, c| acc.checked_add(c.len())).ok_or(H2Error::FrameSizeError)
    }

    #[inline]
    fn advance_data_chunks(chunks: &[&[u8]], ci: &mut usize, off: &mut usize, mut left: usize, mut emit: impl FnMut(&[u8]) -> Result<(), H2Error>) -> Result<(), H2Error> {
        while left > 0
            && let Some(slice) = chunks.get(*ci)
        {
            let rem = &slice[*off..];
            if rem.is_empty() {
                *ci += 1;
                *off = 0;
                continue;
            }
            let take = rem.len().min(left);
            emit(&rem[..take])?;
            *off += take;
            left -= take;
            if *off == slice.len() {
                *ci += 1;
                *off = 0;
            }
        }
        Ok(())
    }

    #[inline]
    fn write_data_slice_frame(hdr: &[u8; FRAME_HEADER_LEN], chunks: &[&[u8]], ci: &mut usize, off: &mut usize, chunk_len: usize, pad_len: u8, out: &mut dyn ByteSink) -> Result<(), H2Error> {
        let wire_len = chunk_len + if pad_len > 0 { 1 + pad_len as usize } else { 0 };
        if let Some(dst) = out.try_claim_slice(FRAME_HEADER_LEN + wire_len) {
            dst[..FRAME_HEADER_LEN].copy_from_slice(hdr);
            let mut pos = FRAME_HEADER_LEN;
            if pad_len > 0 {
                dst[pos] = pad_len;
                pos += 1;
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
        let est = total.max(1).div_ceil(max_f).saturating_mul(FRAME_HEADER_LEN).saturating_add(total);
        out.reserve(est);
        let mut total_flow_len = 0usize;
        let write_res = write_atomic(out, |out| -> Result<(), H2Error> {
            let (mut ci, mut off, mut rem_payload, mut rem_win) = (0usize, 0usize, total, avail_win);
            let mut hdr = [0u8; FRAME_HEADER_LEN];
            loop {
                let chunk_len = rem_payload.min(max_f);
                let is_last = chunk_len == rem_payload;
                let pad_len = if padded { self.select_pad_len(chunk_len, (max_f - chunk_len).min(rem_win.saturating_sub(rem_payload))) } else { 0 };
                let wire_len = chunk_len + if pad_len > 0 { 1 + pad_len as usize } else { 0 };
                let flags = if end_stream && is_last { FrameFlags::END_STREAM } else { 0 } | if pad_len > 0 { FrameFlags::PADDED } else { 0 };
                FrameHeader { length: wire_len as u32, frame_type: FrameType::Data, flags, stream_id }.encode(&mut hdr)?;
                Self::write_data_slice_frame(&hdr, chunks, &mut ci, &mut off, chunk_len, pad_len, out)?;
                total_flow_len += wire_len;
                rem_payload -= chunk_len;
                rem_win = rem_win.saturating_sub(wire_len);
                if rem_payload == 0 {
                    return Ok(());
                }
            }
        });
        let written = write_res.inspect_err(|_| self.restore_padding_rng(saved_rng))?;
        self.finish_data_write(slot, total_flow_len, total, end_stream);
        Ok(written)
    }

    /// Encodes `DATA` frame(s) directly from a disjoint slice chain `chunks` up to peer `max_frame_size` without intermediate allocations, deducting connection & stream send windows.
    #[inline(always)]
    pub fn send_data_vectored(&mut self, stream_id: u32, chunks: &[&[u8]], end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_data_vectored_dyn(stream_id, chunks, end_stream, &mut as_dyn_sink(out))
    }

    /// Coalesced multistream `DATA` batch writer: pre-reserves `out` once and writes `(stream_id, data, end_stream)` items
    /// across multiple streams in a single pass, returning total wire bytes written. Each item is written transactionally via
    /// `send_data`; on error, earlier committed items remain written.
    #[inline(always)]
    pub fn send_data_batch(&mut self, items: &[(u32, &[u8], bool)], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_data_batch_dyn(items, &mut as_dyn_sink(out))
    }

    #[inline(never)]
    fn send_data_batch_dyn(&mut self, items: &[(u32, &[u8], bool)], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        if items.is_empty() {
            return Ok(0);
        }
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
    #[inline(never)]
    fn send_data_vectored_dyn(&mut self, stream_id: u32, chunks: &[&[u8]], end_stream: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let total = Self::checked_chunks_len(chunks)?;
        let slot = self.check_send_data_slot(stream_id, total, end_stream)?;
        self.write_data_slices(stream_id, slot, chunks, total, end_stream, out)
    }

    /// Encodes as much of the disjoint slice chain `chunks` as fits in available send windows without intermediate allocations, setting `END_STREAM` only when all payload bytes are sent and returning `(payload_bytes_sent, wire_bytes_written)`.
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
                let pad_len = if padded { self.select_pad_len(0, max_f.min(avail_win)) } else { 0 };
                let seg = encode_data_segments(stream_id, end_stream, &[], pad_len)?;
                item_flow = if pad_len > 0 { 1 + pad_len as usize } else { 0 };
                item_wire = seg.wire_len();
                out.push(seg);
                return Ok(());
            }
            out.reserve(chunks.len().max(to_send.div_ceil(max_f)));
            let (mut rem_payload, mut rem_win) = (to_send, avail_win);
            for &chunk in chunks {
                if rem_payload == 0 {
                    break;
                }
                if chunk.is_empty() {
                    continue;
                }
                let mut slice = &chunk[..chunk.len().min(rem_payload)];
                while !slice.is_empty() {
                    let (part, rest) = slice.split_at(slice.len().min(max_f));
                    let is_last = part.len() == rem_payload;
                    let pad_len = if padded { self.select_pad_len(part.len(), (max_f - part.len()).min(rem_win.saturating_sub(rem_payload))) } else { 0 };
                    let seg = encode_data_segments(stream_id, end_stream && is_last, part, pad_len)?;
                    let flow = part.len() + if pad_len > 0 { 1 + pad_len as usize } else { 0 };
                    item_flow += flow;
                    item_wire += seg.wire_len();
                    rem_payload -= part.len();
                    rem_win = rem_win.saturating_sub(flow);
                    out.push(seg);
                    slice = rest;
                }
            }
            Ok(())
        })();
        if let Err(e) = res {
            out.truncate(start_len);
            self.restore_padding_rng(saved_rng);
            return Err(e);
        }
        if reset_ping {
            self.mark_ping_strikes_reset();
        }
        self.finish_data_write_core(slot, item_flow, to_send, end_stream);
        Ok(item_wire)
    }

    /// Zero-copy vectored `DATA` encoder for a disjoint slice chain `chunks`: appends [`FrameSegments`] borrowing each payload slice directly without copying payload bytes, respecting `max_frame_size`, send windows, and padding policy.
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
        let (slot, avail) = self.prepare_partial_data(stream_id, total, end_stream)?;
        if total == 0 {
            return self.push_vectored_data_segments((stream_id, slot), &[], 0, end_stream, true, out).map(|w| (0, w));
        }
        if avail == 0 {
            return Ok((0, 0));
        }
        let send_len = total.min(avail);
        let wire = self.push_vectored_data_segments((stream_id, slot), chunks, send_len, end_stream && send_len == total, true, out)?;
        Ok((send_len, wire))
    }

    #[inline]
    fn finish_data_segments<'a>(&mut self, stream_id: u32, slot: u32, data: &'a [u8], end_stream: bool, max_f: usize, avail_win: usize) -> Result<FrameSegments<'a>, H2Error> {
        let pad_len = if self.config.outbound_padding != H2PaddingPolicy::Disabled { self.select_pad_len(data.len(), (max_f - data.len()).min(avail_win.saturating_sub(data.len()))) } else { 0 };
        let flow_len = data.len() + if pad_len > 0 { 1 + pad_len as usize } else { 0 };
        let segs = encode_data_segments(stream_id, end_stream, data, pad_len)?;
        self.finish_data_write(slot, flow_len, data.len(), end_stream);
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
        let max_f = self.effective_max_send_frame_size() as usize;
        if data.is_empty() {
            return Ok((self.finish_data_segments(stream_id, slot, &[], end_stream, max_f, avail_win)?, 0));
        }
        if avail_win == 0 {
            return Ok((FrameSegments::empty(), 0));
        }
        let send_len = data.len().min(max_f).min(avail_win);
        let actual_end = end_stream && send_len == data.len();
        Ok((self.finish_data_segments(stream_id, slot, &data[..send_len], actual_end, max_f, avail_win)?, send_len))
    }

    /// Zero-copy coalesced multistream `DATA` batch encoder: appends [`FrameSegments`] for each `(stream_id, data, end_stream)` item into `out` without copying payload bytes, respecting `max_frame_size`, send windows, and padding policy.
    ///
    /// Pair with `FrameSegments::write_batch_vectored_all` (under `std`) or [`FrameSegments::for_each_batch_slice`] (`#![no_std]`) to flush all frames in a single vectored write. Returns total wire bytes queued; on error, earlier committed items remain queued in `out`.
    pub fn send_data_batch_segments<'a>(&mut self, items: &[(u32, &'a [u8], bool)], out: &mut Vec<FrameSegments<'a>>) -> Result<usize, H2Error> {
        if items.is_empty() {
            return Ok(0);
        }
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

    /// Encodes an RFC 9297 [`Capsule`] directly as `DATA` frame(s) on an active Extended CONNECT `stream_id` with zero intermediate heap allocations.
    #[inline(always)]
    pub fn send_capsule(&mut self, stream_id: u32, capsule: &Capsule<'_>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_capsule_dyn(stream_id, capsule, end_stream, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_capsule_dyn(&mut self, stream_id: u32, capsule: &Capsule<'_>, end_stream: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.is_extended_connect_stream(stream_id), H2Error::CapsuleError);
        let (payload, mut hdr) = (capsule.payload(), [0u8; 16]);
        let hdr_len = marbhttp_header_secure::capsule::encode_raw_capsule_header(capsule.capsule_type(), payload.len() as u64, &mut hdr).map_err(|_| H2Error::CapsuleError)?;
        let total = hdr_len.checked_add(payload.len()).ok_or(H2Error::CapsuleError)?;
        let slot = self.check_send_data_slot(stream_id, total, end_stream)?;
        self.write_data_parts(stream_id, slot, &hdr[..hdr_len], payload, end_stream, out)
    }

    /// Zero-copy partial-window coalesced multistream `DATA` batch encoder: for each `(stream_id, data, end_stream)` item, encodes as many payload bytes as the connection and stream send windows allow into `out` and records the payload bytes sent per item in `sent_lens` (when provided).
    ///
    /// Returns total wire bytes queued into `out`. Items blocked by zero window emit no segments and record `0` in `sent_lens`.
    pub fn send_data_batch_segments_partial<'a>(&mut self, items: &[(u32, &'a [u8], bool)], out: &mut Vec<FrameSegments<'a>>, mut sent_lens: Option<&mut [usize]>) -> Result<usize, H2Error> {
        let mut total_wire = 0usize;
        for (idx, &(sid, data, end_stream)) in items.iter().enumerate() {
            let mut rem = data;
            let mut item_sent = 0usize;
            if rem.is_empty() {
                let (seg, _) = self.send_data_segments_partial(sid, &[], end_stream)?;
                if seg.wire_len() > 0 {
                    total_wire += seg.wire_len();
                    out.push(seg);
                }
            } else {
                while !rem.is_empty() {
                    let (seg, n) = self.send_data_segments_partial(sid, rem, end_stream)?;
                    if n == 0 {
                        break;
                    }
                    total_wire += seg.wire_len();
                    out.push(seg);
                    item_sent += n;
                    rem = &rem[n..];
                }
            }
            if let Some(lens) = sent_lens.as_deref_mut()
                && let Some(slot) = lens.get_mut(idx)
            {
                *slot = item_sent;
            }
        }
        Ok(total_wire)
    }

    /// Encodes a client WebTransport-over-HTTP/2 Extended `CONNECT` request (`:protocol = webtransport`, `:scheme` in `https`/`http`) into `out`, returning the allocated stream ID.
    ///
    /// Requires client role and negotiated WebTransport settings ([`Self::webtransport_negotiated`]).
    #[inline(always)]
    pub fn send_webtransport_request(&mut self, scheme: &[u8], authority: &[u8], path: &[u8], extra_headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<u32, H2Error> {
        self.send_webtransport_request_dyn(scheme, authority, path, extra_headers, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_webtransport_request_dyn(&mut self, scheme: &[u8], authority: &[u8], path: &[u8], extra_headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink) -> Result<u32, H2Error> {
        ensure!(self.config.role == H2Role::Client && self.webtransport_negotiated(), H2Error::ProtocolError);
        ensure!(matches!(scheme, b"https" | b"http"), H2Error::InvalidPseudoHeader);
        let base = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", crate::webtransport::PROTOCOL_WEBTRANSPORT), (b":scheme", scheme), (b":authority", authority), (b":path", path)];
        if extra_headers.is_empty() {
            return self.send_request_inner(false, out, OutboundHeaders::Pairs(&base));
        }
        if extra_headers.len() <= 11 {
            let mut stack = [(b"".as_slice(), b"".as_slice()); 16];
            stack[..5].copy_from_slice(&base);
            stack[5..5 + extra_headers.len()].copy_from_slice(extra_headers);
            return self.send_request_inner(false, out, OutboundHeaders::Pairs(&stack[..5 + extra_headers.len()]));
        }
        let mut hdrs = Vec::with_capacity(5 + extra_headers.len());
        hdrs.extend_from_slice(&base);
        hdrs.extend_from_slice(extra_headers);
        self.send_request_inner(false, out, OutboundHeaders::Pairs(&hdrs))
    }

    /// Encodes a server `200` response accepting a WebTransport-over-HTTP/2 Extended `CONNECT` request on `stream_id` into `out`.
    ///
    /// Requires server role, negotiated WebTransport settings ([`Self::webtransport_negotiated`]), and an active Extended CONNECT `stream_id`.
    #[inline(always)]
    pub fn accept_webtransport_request(&mut self, stream_id: u32, extra_headers: &[(&[u8], &[u8])], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.accept_webtransport_request_dyn(stream_id, extra_headers, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn accept_webtransport_request_dyn(&mut self, stream_id: u32, extra_headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.config.role == H2Role::Server && self.webtransport_negotiated() && self.is_extended_connect_stream(stream_id), H2Error::ProtocolError);
        if extra_headers.is_empty() {
            return self.send_response_inner(stream_id, false, out, OutboundHeaders::Pairs(&[(b":status", b"200")]));
        }
        if extra_headers.len() <= 15 {
            let mut stack = [(b"".as_slice(), b"".as_slice()); 16];
            stack[0] = (b":status".as_slice(), b"200".as_slice());
            stack[1..1 + extra_headers.len()].copy_from_slice(extra_headers);
            return self.send_response_inner(stream_id, false, out, OutboundHeaders::Pairs(&stack[..1 + extra_headers.len()]));
        }
        let mut hdrs = Vec::with_capacity(1 + extra_headers.len());
        hdrs.push((b":status".as_slice(), b"200".as_slice()));
        hdrs.extend_from_slice(extra_headers);
        self.send_response_inner(stream_id, false, out, OutboundHeaders::Pairs(&hdrs))
    }

    /// Encodes a WebTransport-over-HTTP/2 [`crate::webtransport::WtCapsule`] as `DATA` frame(s) on an active Extended CONNECT `stream_id` with zero heap allocation.
    #[inline(always)]
    pub fn send_wt_capsule(&mut self, stream_id: u32, capsule: &crate::webtransport::WtCapsule<'_>, end_stream: bool, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_wt_capsule_dyn(stream_id, capsule, end_stream, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_wt_capsule_dyn(&mut self, stream_id: u32, capsule: &crate::webtransport::WtCapsule<'_>, end_stream: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.is_extended_connect_stream(stream_id), H2Error::CapsuleError);
        let mut prefix = [0u8; 32];
        let (plen, body) = crate::webtransport::encode_wt_capsule_parts(capsule, &mut prefix)?;
        let total = plen.checked_add(body.len()).ok_or(H2Error::CapsuleError)?;
        let slot = self.check_send_data_slot(stream_id, total, end_stream)?;
        self.write_data_parts(stream_id, slot, &prefix[..plen], body, end_stream, out)
    }
}
