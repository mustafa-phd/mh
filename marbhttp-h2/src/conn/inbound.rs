//! Inbound HTTP/2 frame dispatch, header-block assembly, Server Push reception, flow-control enforcement, RFC 9297 capsule decoding, and transactional auto-replies.

use super::{
    add_window_i32, sink_has_capacity, BatchFeedError, ContinuationState, FeedError, FeedOutcome, H2Connection, H2Event, H2Role, HeaderBlockKind, StreamState, FLAG_METHOD_MASK, F_FAST_READY, F_LOC_PUSH_DISABLED,
    F_PREFACE_RECV, F_RECOMBINE_COOKIES, F_REM_SETTINGS_RECV, F_SERVER, GOAWAY_NONE, IDLE_MIN_PING_INTERVAL_US, MAX_PENDING_PRIORITIES,
};
use crate::{
    error::{ErrorCode, H2Error},
    frame::{decode_raw_header, encode_frame, fast_unpadded_stream_payload, parse_frame_for_conn_raw, CapsuleReader, Frame, FrameFlags, FrameType, RawHeader, StreamPriority, FRAME_HEADER_LEN, MAX_WINDOW_SIZE},
    lifecycle::PendingReply,
    sched::StreamInit,
    validate::{validate_h2_response, validate_h2_trailers, validate_req_cold, RequestMethod},
};
use alloc::boxed::Box;
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, expected_response_body_len},
    ByteSink, SecureError,
};

impl H2Connection {
    /// Verifies and consumes the 24-byte client connection preface from `buf`.
    pub fn feed_preface(&mut self, buf: &[u8]) -> Result<usize, H2Error> {
        let c = crate::frame::verify_preface(buf)?;
        self.flags |= F_PREFACE_RECV;
        self.sync_fast_ready();
        Ok(c)
    }

    #[cold]
    #[inline(never)]
    fn handle_parse_error_raw(&mut self, raw: RawHeader, err: H2Error) -> H2Error {
        self.last_consumed_frame_len = 0;
        if !err.is_stream_error() {
            return err;
        }
        if self.config.require_preface && !self.has_flag(F_REM_SETTINGS_RECV) {
            return H2Error::ProtocolError;
        } else if self.has_continuation() {
            return H2Error::ContinuationRequired;
        } else if !self.is_known_stream(raw.sid) {
            return H2Error::ProtocolError;
        }
        self.last_consumed_frame_len = (FRAME_HEADER_LEN as u32) + raw.length();
        self.remove_stream(raw.sid);
        self.record_stream_error(raw.sid, err)
    }

    #[cold]
    #[inline(never)]
    fn feed_frame_incomplete(&mut self) -> H2Error {
        if self.last_stream_error.is_some() {
            self.last_stream_error = None;
            self.sync_fast_ready();
        }
        self.last_consumed_frame_len = 0;
        if self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV) {
            H2Error::InvalidPreface
        } else {
            H2Error::Incomplete
        }
    }

    #[cold]
    #[inline(never)]
    fn finish_frame_err(&mut self, sid: u32, e: H2Error) -> H2Error {
        if e.is_stream_error() && self.last_stream_error.is_none() {
            self.record_stream_error(sid, e)
        } else {
            e
        }
    }
    #[inline(always)]
    fn finish_frame<'a>(&mut self, sid: u32, consumed: usize, res: Result<H2Event<'a>, H2Error>) -> Result<(H2Event<'a>, usize), H2Error> {
        match res {
            Ok(ev) => Ok((ev, consumed)),
            Err(e) => Err(self.finish_frame_err(sid, e)),
        }
    }

    /// Parses and processes a single HTTP/2 frame from `buf`, returning `(H2Event, bytes_consumed)` and recording [`Self::last_consumed_frame_len`].
    #[inline]
    pub fn feed_frame<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if let Some((hdr_bytes, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() {
            if self.has_flag(F_FAST_READY) {
                return self.feed_frame_raw(hdr_bytes, decode_raw_header(hdr_bytes), rest);
            }
            self.feed_frame_slow_raw(hdr_bytes, rest)
        } else {
            Err(self.feed_frame_incomplete())
        }
    }

    #[inline]
    fn feed_frame_raw<'a>(&mut self, hdr_bytes: &[u8; FRAME_HEADER_LEN], raw: RawHeader, rest: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if self.has_flag(F_FAST_READY)
            && let Some((ty, payload, consumed)) = fast_unpadded_stream_payload(raw, rest, self.config.max_frame_size)
        {
            self.last_consumed_frame_len = consumed as u32;
            let r = if ty == 0 {
                self.handle_data_fast(raw.sid, (raw.flags & FrameFlags::END_STREAM) != 0, payload, payload.len() as i32, 0, true)
            } else {
                self.handle_headers_fast(raw.sid, (raw.flags & FrameFlags::END_STREAM) != 0, (raw.flags & FrameFlags::END_HEADERS) != 0, payload, true)
            };
            return self.finish_frame(raw.sid, consumed, r);
        }
        self.feed_frame_slow_raw(hdr_bytes, rest)
    }

    #[cold]
    #[inline(never)]
    fn feed_frame_slow_raw<'a>(&mut self, hdr_bytes: &[u8; FRAME_HEADER_LEN], rest: &'a [u8]) -> Result<(H2Event<'a>, usize), H2Error> {
        if self.last_stream_error.is_some() {
            self.last_stream_error = None;
            self.sync_fast_ready();
        }
        let raw = decode_raw_header(hdr_bytes);
        if self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV) {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::InvalidPreface);
        }
        let (frame, consumed) = match parse_frame_for_conn_raw(raw, rest, self.active_max_frame_size()) {
            Ok(v) => v,
            Err(err) => return Err(self.handle_parse_error_raw(raw, err)),
        };
        if self.config.require_preface && !self.has_flag(F_REM_SETTINGS_RECV) && !matches!(frame, Frame::Settings { ack: false, .. }) {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::ProtocolError);
        }
        if let Some(cont) = self.cold.as_deref().and_then(|c| c.continuation.as_deref())
            && !matches!(frame, Frame::Continuation { stream_id, .. } if stream_id == cont.stream_id)
        {
            self.last_consumed_frame_len = 0;
            return Err(H2Error::ContinuationRequired);
        }
        self.last_consumed_frame_len = consumed as u32;
        let mut frame_sid = 0u32;
        let cold_none = self.cold.is_none();
        let res = match frame {
            Frame::Headers { stream_id, end_stream, end_headers, header_block, .. } => {
                frame_sid = stream_id;
                self.handle_headers_fast(stream_id, end_stream, end_headers, header_block, cold_none)
            }
            Frame::Data { stream_id, end_stream, data, .. } => {
                frame_sid = stream_id;
                let fl = consumed - FRAME_HEADER_LEN;
                self.handle_data_fast(stream_id, end_stream, data, fl as i32, fl.saturating_sub(data.len()) as u32, cold_none)
            }
            other => self.handle_control_frame(other, &mut frame_sid),
        };
        self.finish_frame(frame_sid, consumed, res)
    }

    /// Parses and processes a single HTTP/2 frame from `buf`, returning `Err((error, consumed))` on failure so callers can advance past stream-scoped errors.
    #[inline]
    pub fn feed_frame_with_consumed<'a>(&mut self, buf: &'a [u8]) -> Result<(H2Event<'a>, usize), (H2Error, usize)> {
        self.feed_frame(buf).map_err(|err| (err, self.last_consumed_frame_len as usize))
    }

    /// Parses and processes all complete HTTP/2 frames in `buf` in a single tight loop, invoking `on_event` for each event and returning `(events_emitted, bytes_consumed)`.
    ///
    /// Stops cleanly when a partial trailing frame remains (`H2Error::Incomplete`). On any other error from frame parsing or
    /// `on_event`, returns [`BatchFeedError`] preserving both `frames_consumed` and `bytes_consumed` (including any frame
    /// whose state was already committed or skipped on a stream-scoped error) so callers can advance `buf` safely.
    #[inline]
    pub fn feed_frames_batch_progress<'a>(&mut self, buf: &'a [u8], mut on_event: impl FnMut(H2Event<'a>, &H2Connection) -> Result<(), H2Error>) -> Result<(usize, usize), BatchFeedError> {
        let (mut pos, mut count) = (0usize, 0usize);
        while pos < buf.len() {
            match self.feed_frame(&buf[pos..]) {
                Ok((ev, n)) => {
                    pos += n;
                    count += 1;
                    if let Err(error) = on_event(ev, self) {
                        return Err(BatchFeedError { error, frames_consumed: count, bytes_consumed: pos });
                    }
                }
                Err(H2Error::Incomplete) => break,
                Err(error) => {
                    pos += self.last_consumed_frame_len as usize;
                    return Err(BatchFeedError { error, frames_consumed: count, bytes_consumed: pos });
                }
            }
        }
        Ok((count, pos))
    }

    /// Parses and processes all complete HTTP/2 frames in `buf` in a single tight loop, invoking `on_event` for each event and returning `(events_emitted, bytes_consumed)`.
    ///
    /// Stops cleanly when a partial trailing frame remains (`H2Error::Incomplete`), returning the events emitted and bytes consumed for all complete frames processed so far. Use [`Self::feed_frames_batch_progress`] to preserve partial progress when an error occurs mid-batch.
    #[inline]
    pub fn feed_frames_batch<'a>(&mut self, buf: &'a [u8], on_event: impl FnMut(H2Event<'a>, &H2Connection) -> Result<(), H2Error>) -> Result<(usize, usize), H2Error> {
        self.feed_frames_batch_progress(buf, on_event).map_err(|e| e.error)
    }

    #[cold]
    #[inline(never)]
    fn fail_capsule_stream(&mut self, stream_id: u32) -> H2Error {
        let err = self.record_stream_error(stream_id, H2Error::CapsuleError);
        self.remove_stream(stream_id);
        err
    }

    /// Feeds incremental `DATA` bytes from an active (or pending-EOF) Extended CONNECT stream into its bounded RFC 9297 [`CapsuleReader`], emitting [`H2Event::Capsule`] events and isolating framing errors to `stream_id`.
    pub fn feed_capsule_data<F: FnMut(H2Event<'_>, &H2Connection)>(&mut self, stream_id: u32, data: &[u8], end_stream: bool, mut on_event: F) -> Result<(), H2Error> {
        let is_active = self.is_extended_connect_stream(stream_id);
        let is_pending_eof = !is_active && self.cold.as_deref_mut().and_then(|c| c.capsules.as_deref_mut()).is_some_and(|cap| cap.take_pending_eof(stream_id));
        ensure!(is_active || is_pending_eof, H2Error::CapsuleError);
        let reader = self.cold.as_deref_mut().and_then(|c| c.capsules.as_deref_mut()).and_then(|cap| {
            let r = cap.capsule_readers.remove(stream_id as u64)?;
            cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(r.buffered_len());
            Some(r)
        });
        let rem_budget = (self.config.max_body.min(1024 * 1024) as usize).saturating_sub(self.capsule_buffered_bytes());
        let mut reader = match reader {
            Some(mut r) => {
                r.set_max_capsule_len(rem_budget);
                r
            }
            None => CapsuleReader::new(rem_budget),
        };
        if !data.is_empty() && reader.feed(data, |capsule| on_event(H2Event::Capsule { stream_id, capsule }, self)).is_err() {
            return Err(self.fail_capsule_stream(stream_id));
        }
        if end_stream || is_pending_eof {
            if reader.finish().is_err() {
                return Err(self.fail_capsule_stream(stream_id));
            }
        } else if !reader.is_empty() {
            if reader.buffered_len() > rem_budget {
                return Err(self.fail_capsule_stream(stream_id));
            }
            let cap = self.cold_mut().capsules_mut();
            cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_add(reader.buffered_len());
            if let Some(prev) = cap.capsule_readers.insert(stream_id as u64, reader) {
                cap.capsule_buffered_bytes = cap.capsule_buffered_bytes.saturating_sub(prev.buffered_len());
            }
        }
        Ok(())
    }

    /// Feeds incremental `DATA` bytes from a WebTransport Extended CONNECT stream into its bounded RFC 9297 [`CapsuleReader`], decoding and applying each WebTransport capsule to `session` and invoking `on_capsule`.
    pub fn feed_wt_capsule_data<F: FnMut(crate::webtransport::WtCapsule<'_>)>(
        &mut self, stream_id: u32, session: &mut crate::webtransport::WebTransportSession, data: &[u8], end_stream: bool, mut on_capsule: F,
    ) -> Result<(), H2Error> {
        let mut wt_err = None;
        let feed_res = self.feed_capsule_data(stream_id, data, end_stream, |ev, _| {
            if wt_err.is_some() {
                return;
            }
            if let H2Event::Capsule { capsule, .. } = ev {
                match session.feed_h2_capsule(&capsule) {
                    Ok(wt) => on_capsule(wt),
                    Err(e) => wt_err = Some(e),
                }
            }
        });
        if let Some(err) = wt_err {
            self.remove_stream(stream_id);
            return Err(self.record_stream_error(stream_id, err));
        }
        feed_res
    }

    #[cold]
    #[inline(never)]
    fn emit_pending_reply(&mut self, reply: PendingReply, queued: bool, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        match reply {
            PendingReply::SettingsAck => encode_frame(&Frame::Settings { ack: true, payload: &[] }, out),
            PendingReply::PingAck(opaque_data) => encode_frame(&Frame::Ping { ack: true, opaque_data }, out),
            PendingReply::RstStream(stream_id, error_code) => {
                let w = encode_frame(&Frame::RstStream { stream_id, error_code }, out)?;
                if !queued {
                    self.record_reset(stream_id, true);
                }
                Ok(w)
            }
            PendingReply::RstStreamAndConnWindowUpdate(stream_id, error_code) => self.emit_rst_and_conn_window_update(stream_id, error_code, out),
            PendingReply::GoAway(last_stream_id, error_code, debug_data) if queued => {
                if self.local_goaway_last_stream_id != GOAWAY_NONE {
                    let prev = self.local_goaway_last_stream_id - 1;
                    let is_fatal = error_code != ErrorCode::NoError;
                    if last_stream_id > prev || (last_stream_id == prev && (!is_fatal || self.cold.as_deref().is_some_and(|c| c.local_goaway_fatal))) {
                        return Ok(0);
                    }
                }
                self.send_goaway_dyn(last_stream_id, error_code, debug_data, out)
            }
            PendingReply::GoAway(last_stream_id, error_code, debug_data) => self.send_goaway_dyn(last_stream_id, error_code, debug_data, out),
            PendingReply::ConnWindowUpdate => self.release_capacity_inner(0, 0, 0, out),
        }
    }

    #[inline]
    fn effective_local_goaway_last_stream_id(&self) -> Option<u32> {
        let ga = self.effective_local_goaway_encoded();
        (ga != GOAWAY_NONE).then(|| ga - 1)
    }

    #[cold]
    #[inline(never)]
    fn enqueue_pending_reply(&mut self, reply: PendingReply) -> Result<(), H2Error> {
        if let PendingReply::GoAway(last_stream_id, error_code, _) = reply {
            let is_fatal = error_code != ErrorCode::NoError;
            if let Some(prev) = self.effective_local_goaway_last_stream_id()
                && (last_stream_id > prev || (last_stream_id == prev && (!is_fatal || self.has_fatal_local_goaway())))
            {
                return Ok(());
            }
            let max_cap = self.config.max_outbound_control_frames;
            let c = self.cold_mut();
            if is_fatal {
                ensure!(max_cap > 0, H2Error::OutboundControlFrameLimitExceeded);
                c.pending_replies.retain(|r| !matches!(r, PendingReply::GoAway(..)));
                if c.pending_replies.len() >= max_cap
                    && let Some(PendingReply::ConnWindowUpdate) = c.pending_replies.pop_back()
                {
                    c.pending_conn_window_update = false;
                }
                c.queued_goaway_fatal = true;
            } else {
                ensure!(c.pending_replies.len() < max_cap, H2Error::OutboundControlFrameLimitExceeded);
            }
            c.queued_goaway_last_stream_id = if c.queued_goaway_last_stream_id == GOAWAY_NONE { last_stream_id + 1 } else { c.queued_goaway_last_stream_id.min(last_stream_id + 1) };
            if is_fatal {
                c.pending_replies.push_front(reply);
            } else {
                c.pending_replies.push_back(reply);
            }
            return Ok(());
        }
        let max_cap = self.config.max_outbound_control_frames;
        let c = self.cold_mut();
        if matches!(reply, PendingReply::ConnWindowUpdate) && c.pending_conn_window_update {
            return Ok(());
        }
        ensure!(c.pending_replies.len() < max_cap, H2Error::OutboundControlFrameLimitExceeded);
        if matches!(reply, PendingReply::ConnWindowUpdate) {
            c.pending_conn_window_update = true;
        }
        c.pending_replies.push_back(reply);
        if let PendingReply::RstStream(stream_id, _) | PendingReply::RstStreamAndConnWindowUpdate(stream_id, _) = reply {
            self.record_reset(stream_id, true);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn flush_pending_reply(&mut self, out: &mut dyn ByteSink) -> Result<usize, FeedError> {
        let mut total = 0usize;
        while let Some(&reply) = self.cold.as_deref().and_then(|c| c.pending_replies.front()) {
            match self.emit_pending_reply(reply, true, out) {
                Ok(w) => {
                    total += w;
                    if let Some(c) = self.cold.as_deref_mut() {
                        c.pending_replies.pop_front();
                        if matches!(reply, PendingReply::ConnWindowUpdate) {
                            c.pending_conn_window_update = false;
                        } else if matches!(reply, PendingReply::GoAway(..)) && !c.pending_replies.iter().any(|r| matches!(r, PendingReply::GoAway(..))) {
                            c.queued_goaway_last_stream_id = GOAWAY_NONE;
                            c.queued_goaway_fatal = false;
                        }
                    }
                }
                Err(error) => return Err(FeedError { error, consumed: 0, written: total }),
            }
        }
        Ok(total)
    }

    #[inline]
    fn push_promise_will_cancel(&self, stream_id: u32, promised_stream_id: u32) -> bool {
        !self.config.enable_push || !self.streams.get(stream_id).is_some_and(|e| matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal)) || self.is_goaway_refused(promised_stream_id)
    }

    #[inline]
    fn push_promise_needs_cancel_space(&self, raw: RawHeader, payload: &[u8]) -> bool {
        if self.config.role != H2Role::Client || self.has_flag(F_LOC_PUSH_DISABLED) || (raw.flags & FrameFlags::END_HEADERS) == 0 {
            return false;
        }
        if !self.config.enable_push || !self.streams.get(raw.sid).is_some_and(|e| matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal)) {
            return true;
        }
        let off = usize::from((raw.flags & FrameFlags::PADDED) != 0);
        let Some(pid_bytes) = payload.get(off..off + 4) else { return false };
        let pid = u32::from_be_bytes([pid_bytes[0], pid_bytes[1], pid_bytes[2], pid_bytes[3]]) & crate::frame::STREAM_ID_MASK;
        self.is_goaway_refused(pid)
    }

    #[cold]
    #[inline(never)]
    fn precheck_reply_capacity_raw(&self, raw: RawHeader, rest: &[u8], out: &mut dyn ByteSink) -> bool {
        if out.is_unbounded() || (self.config.require_preface && self.config.role == H2Role::Server && !self.has_flag(F_PREFACE_RECV)) {
            return true;
        }
        let length = raw.length();
        if (length as usize) > rest.len() {
            return true;
        }
        if let Some(cont) = self.cold.as_deref().and_then(|c| c.continuation.as_deref()) {
            if raw.ty() == 9
                && raw.sid == cont.stream_id
                && (raw.flags & FrameFlags::END_HEADERS) != 0
                && let HeaderBlockKind::PushPromise { promised_stream_id } = cont.kind
                && self.push_promise_will_cancel(cont.stream_id, promised_stream_id)
            {
                return sink_has_capacity(out, 13);
            }
            return true;
        }
        let payload = &rest[..length as usize];
        let need = match raw.ty() {
            0 if length > 0 && raw.sid != 0 => match self.streams.get(raw.sid) {
                None if self.is_goaway_refused(raw.sid) || self.is_locally_reset(raw.sid) => 13,
                None if self.is_known_closed(raw.sid) && self.closed_stream_error(raw.sid).is_some_and(|e| e.is_stream_error()) => 26,
                Some(e) if (length as i32) <= self.conn_recv_window && (e.state == StreamState::HalfClosedRemote || (e.state.has_active_recv_window() && e.headers_received() && (length as i32) > e.recv_window)) => 26,
                _ => return true,
            },
            4 if (raw.flags & FrameFlags::ACK) == 0 => 9,
            6 if (raw.flags & FrameFlags::ACK) == 0 => 17,
            6 if length == 8 && self.timers().and_then(|t| t.graceful_shutdown_ping).is_some_and(|p| payload == p) => 17,
            5 if self.push_promise_needs_cancel_space(raw, payload) => 13,
            _ => return true,
        };
        sink_has_capacity(out, need)
    }

    #[cold]
    #[inline(never)]
    fn auto_bdp_on_event(&mut self, event: &H2Event<'_>, out: &mut dyn ByteSink) -> usize {
        let max_win = self.config.bdp_max_window_size;
        if max_win <= self.config.initial_connection_window_size {
            return 0;
        }
        match *event {
            H2Event::Data { data, .. } if !data.is_empty() && !self.timers().is_some_and(|t| t.bdp.ping_in_flight || t.last_now_us.is_some_and(|now| now < t.bdp.next_probe_us)) && sink_has_capacity(out, 17) => {
                let (now, seq) = {
                    let t = self.timers_mut();
                    t.bdp_ping_seq = t.bdp_ping_seq.wrapping_add(1);
                    (t.last_now_us, t.bdp_ping_seq)
                };
                self.send_bdp_ping_inner(now, (0x4244_5000_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes(), out).unwrap_or(0)
            }
            H2Event::Ping { ack: true, opaque_data } if self.timers().and_then(|t| t.bdp.match_ack(opaque_data)).is_some() => {
                let (now, before) = (self.timers().and_then(|t| t.last_now_us), out.len());
                match self.on_bdp_ping_ack_inner(opaque_data, now, max_win, out) {
                    Ok(_) => out.len().saturating_sub(before),
                    Err(_) => {
                        if let Some(t) = self.timers_mut_existing() {
                            let sent = t.bdp.ping_sent_us;
                            t.bdp.record_rtt(now, sent);
                            t.bdp.ping_in_flight = false;
                            t.bdp.schedule_next_probe(now, false);
                        }
                        0
                    }
                }
            }
            _ => 0,
        }
    }

    /// Drains queued automatic control replies (`GOAWAY`, `RST_STREAM`, `SETTINGS ACK`, `PING ACK`, or `WINDOW_UPDATE`) in FIFO order into `out`.
    #[inline]
    pub fn drain_pending_into(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        if self.cold.as_deref().is_some_and(|c| !c.pending_replies.is_empty()) {
            match self.flush_pending_reply(&mut as_dyn_sink(out)) {
                Ok(w) => Ok(w),
                Err(fe) if fe.error == H2Error::BufferTooSmall && fe.written > 0 => Ok(fe.written),
                Err(fe) => Err(fe.error),
            }
        } else {
            Ok(0)
        }
    }

    #[inline]
    fn emit_or_queue_reply(&mut self, reply: PendingReply, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        if self.cold.as_deref().is_some_and(|c| !c.pending_replies.is_empty()) {
            self.enqueue_pending_reply(reply)?;
            return Ok(0);
        }
        match self.emit_pending_reply(reply, false, out) {
            Ok(w) => Ok(w),
            Err(H2Error::BufferTooSmall) => {
                self.enqueue_pending_reply(reply)?;
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    #[cold]
    #[inline(never)]
    fn finish_feed_into_err(&mut self, error: H2Error, consumed: usize, prev_written: usize, out: &mut dyn ByteSink) -> FeedError {
        let reply = if error.is_stream_error() {
            let release = self.pending_conn_release() > 0;
            match self.take_last_stream_error() {
                Some(c) if release => Some(PendingReply::RstStreamAndConnWindowUpdate(c.stream_id, c.error_code)),
                Some(c) => Some(PendingReply::RstStream(c.stream_id, c.error_code)),
                None if release => Some(PendingReply::ConnWindowUpdate),
                None => None,
            }
        } else if error.is_connection_error() && self.effective_local_goaway_last_stream_id().is_none_or(|prev| self.last_remote_stream_id < prev || (self.last_remote_stream_id == prev && !self.has_fatal_local_goaway()))
        {
            let debug = match error {
                H2Error::PingStrikeLimitExceeded => b"too_many_pings".as_slice(),
                H2Error::DataFrameBudgetExceeded => b"too_many_data_frames".as_slice(),
                _ => &[],
            };
            Some(PendingReply::GoAway(self.last_remote_stream_id, error.error_code(), debug))
        } else {
            None
        };
        if let Some(r) = reply {
            match self.emit_or_queue_reply(r, out) {
                Ok(extra) => return FeedError { error, consumed, written: prev_written + extra },
                Err(H2Error::OutboundControlFrameLimitExceeded) => return FeedError { error: H2Error::OutboundControlFrameLimitExceeded, consumed, written: prev_written },
                Err(_) => return FeedError { error, consumed, written: prev_written },
            }
        }
        FeedError { error, consumed, written: prev_written }
    }

    /// Transactionally processes a single HTTP/2 frame from `buf` and emits mandatory RFC 9113 replies (`SETTINGS ACK`, `PING ACK`, `RST_STREAM`, `GOAWAY`, ignored `DATA` connection `WINDOW_UPDATE`, and optional automatic BDP probes/updates) atomically into `out`.
    #[inline(always)]
    pub fn feed_frame_into<'a>(&mut self, buf: &'a [u8], out: &mut (impl ByteSink + ?Sized)) -> Result<FeedOutcome<'a>, FeedError> {
        self.feed_frame_into_dyn(buf, &mut as_dyn_sink(out))
    }

    #[inline(never)]
    fn feed_frame_into_dyn<'a>(&mut self, buf: &'a [u8], out: &mut dyn ByteSink) -> Result<FeedOutcome<'a>, FeedError> {
        let prev_w = if self.cold.as_deref().is_some_and(|c| !c.pending_replies.is_empty()) {
            match self.flush_pending_reply(out) {
                Ok(w) => w,
                Err(fe) if fe.error == H2Error::BufferTooSmall => fe.written,
                Err(fe) => return Err(fe),
            }
        } else {
            0
        };
        let res = if let Some((hdr_bytes, rest)) = buf.split_first_chunk::<FRAME_HEADER_LEN>() {
            let raw = decode_raw_header(hdr_bytes);
            if !out.is_unbounded() && !self.precheck_reply_capacity_raw(raw, rest, out) {
                return Err(FeedError { error: H2Error::BufferTooSmall, consumed: 0, written: prev_w });
            }
            self.feed_frame_raw(hdr_bytes, raw, rest).map_err(|e| (e, self.last_consumed_frame_len as usize))
        } else {
            Err((self.feed_frame_incomplete(), 0))
        };
        match res {
            Ok((event, consumed)) => {
                let reply = match event {
                    H2Event::Settings { ack: false } => Some(PendingReply::SettingsAck),
                    H2Event::Ping { ack: false, opaque_data } => Some(PendingReply::PingAck(opaque_data)),
                    H2Event::Ping { ack: true, opaque_data } if self.timers().and_then(|t| t.graceful_shutdown_ping) == Some(opaque_data) => {
                        Some(PendingReply::GoAway(self.last_remote_stream_id, ErrorCode::NoError, &[]))
                    }
                    H2Event::PushPromiseCancelled { promised_stream_id, .. } => Some(PendingReply::RstStream(promised_stream_id, ErrorCode::Cancel)),
                    H2Event::Ignored { frame_type: FrameType::Data, .. } if self.pending_conn_release() > 0 => Some(PendingReply::ConnWindowUpdate),
                    _ => None,
                };
                let mut written = prev_w;
                if let Some(r) = reply {
                    written += self.emit_or_queue_reply(r, out).map_err(|error| FeedError { error, consumed, written })?;
                }
                if self.config.bdp_max_window_size > self.config.initial_connection_window_size {
                    written += self.auto_bdp_on_event(&event, out);
                }
                Ok(FeedOutcome { event, consumed, written })
            }
            Err((err, consumed)) => Err(self.finish_feed_into_err(err, consumed, prev_w, out)),
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_control_frame<'a>(&mut self, frame: Frame<'a>, frame_sid: &mut u32) -> Result<H2Event<'a>, H2Error> {
        match frame {
            Frame::Settings { ack, payload } => {
                if ack {
                    self.apply_acked_local_settings()?;
                } else {
                    let max_cf = self.config.max_control_frames;
                    let c = self.cold_mut();
                    ensure!(c.control_frame_streak < max_cf, H2Error::ControlFrameLimitExceeded);
                    self.apply_remote_settings(payload)?;
                    self.cold_mut().control_frame_streak = self.cold_mut().control_frame_streak.saturating_add(1);
                    self.flags |= F_REM_SETTINGS_RECV;
                    self.sync_fast_ready();
                }
                Ok(H2Event::Settings { ack })
            }
            Frame::Ping { ack, opaque_data } => {
                self.record_control_frame()?;
                if ack {
                    let ka_int = self.config.keep_alive_interval_us;
                    if let Some(t) = self.timers_mut_existing()
                        && t.keep_alive_ping_deadline_us.is_some()
                        && t.keep_alive_opaque == opaque_data
                    {
                        t.keep_alive_ping_deadline_us = None;
                        if ka_int > 0 {
                            t.keep_alive_next_probe_us = t.last_now_us.map(|now| now.saturating_add(ka_int));
                        }
                    }
                } else if self.config.role == H2Role::Server && self.config.keep_alive_min_ping_interval_us > 0 {
                    let min_int = if self.active_stream_count() == 0 && !self.config.keep_alive_permit_without_stream { IDLE_MIN_PING_INTERVAL_US } else { self.config.keep_alive_min_ping_interval_us };
                    let max_strikes = self.config.keep_alive_max_ping_strikes;
                    if let Some(t) = self.timers_mut_existing()
                        && let Some(now) = t.last_now_us
                    {
                        if t.reset_ping_strikes {
                            (t.ping_strikes, t.reset_ping_strikes) = (0, false);
                        }
                        if let Some(last) = t.last_peer_ping_us
                            && now.saturating_sub(last) < min_int
                        {
                            t.ping_strikes = t.ping_strikes.saturating_add(1);
                            ensure!(t.ping_strikes <= max_strikes, H2Error::PingStrikeLimitExceeded);
                        } else {
                            t.ping_strikes = 0;
                        }
                        t.last_peer_ping_us = Some(now);
                    }
                }
                Ok(H2Event::Ping { ack, opaque_data })
            }
            Frame::GoAway { last_stream_id, error_code, debug_data } => {
                self.record_control_frame()?;
                ensure!(self.remote_goaway_last_stream_id == GOAWAY_NONE || last_stream_id < self.remote_goaway_last_stream_id, H2Error::ProtocolError);
                self.remote_goaway_last_stream_id = last_stream_id + 1;
                self.abort_unprocessed_local_streams(last_stream_id);
                Ok(H2Event::GoAway { last_stream_id, error_code, debug_data })
            }
            Frame::Priority { stream_id, priority } => self.record_control_frame().map(|()| H2Event::Priority { stream_id, priority }),
            Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value } => {
                const MAX_PRIORITY_FIELD_VALUE_LEN: usize = 1024;
                ensure!(self.config.role == H2Role::Server, H2Error::ProtocolError);
                self.record_control_frame()?;
                if priority_field_value.len() <= MAX_PRIORITY_FIELD_VALUE_LEN
                    && let Some(prio) = StreamPriority::try_parse(priority_field_value)
                {
                    if push {
                        if self.is_pushed_stream(prioritized_element_id) {
                            self.set_stream_priority(prioritized_element_id, prio);
                        }
                    } else if !self.set_stream_priority(prioritized_element_id, prio) && !self.is_known_closed(prioritized_element_id) {
                        let c = self.cold_mut();
                        if c.pending_priorities.get(prioritized_element_id as u64).is_some() || c.pending_priorities.len() < MAX_PENDING_PRIORITIES {
                            c.pending_priorities.insert(prioritized_element_id as u64, prio);
                            if c.pending_priority_min_sid == 0 || prioritized_element_id < c.pending_priority_min_sid {
                                c.pending_priority_min_sid = prioritized_element_id;
                            }
                        }
                    }
                }
                Ok(H2Event::PriorityUpdate { push, prioritized_element_id, priority_field_value })
            }
            Frame::WindowUpdate { stream_id, increment } => {
                *frame_sid = stream_id;
                self.record_control_frame()?;
                self.apply_window_update(stream_id, increment).map(|()| H2Event::WindowUpdate { stream_id, increment })
            }
            Frame::RstStream { stream_id, error_code } => {
                *frame_sid = stream_id;
                self.handle_rst_stream(stream_id).map(|()| H2Event::RstStream { stream_id, error_code })
            }
            Frame::Continuation { stream_id, end_headers, header_block } => {
                *frame_sid = stream_id;
                self.handle_continuation(stream_id, end_headers, header_block)
            }
            Frame::PushPromise { stream_id, end_headers, promised_stream_id, header_block, .. } => {
                *frame_sid = stream_id;
                self.handle_push_promise(stream_id, end_headers, promised_stream_id, header_block)
            }
            Frame::AltSvc { stream_id, origin, field_value } => {
                self.record_control_frame()?;
                if self.config.role == H2Role::Server || (stream_id == 0) == origin.is_empty() {
                    Ok(H2Event::Ignored { frame_type: FrameType::AltSvc, stream_id })
                } else {
                    Ok(H2Event::AltSvc { stream_id, origin, field_value })
                }
            }
            Frame::Origin { payload } => {
                self.record_control_frame()?;
                if self.config.role == H2Role::Server {
                    Ok(H2Event::Ignored { frame_type: FrameType::Origin, stream_id: 0 })
                } else {
                    Ok(H2Event::Origin { payload })
                }
            }
            Frame::Unknown { header, payload } => {
                self.record_control_frame()?;
                let raw_ty = header.frame_type.as_u8();
                if self.is_extension_frame_registered(raw_ty) {
                    Ok(H2Event::ExtensionFrame { frame_type: raw_ty, flags: header.flags, stream_id: header.stream_id, payload })
                } else {
                    Ok(H2Event::Ignored { frame_type: header.frame_type, stream_id: header.stream_id })
                }
            }
            Frame::Headers { .. } | Frame::Data { .. } => Err(H2Error::ProtocolError),
        }
    }

    fn apply_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        if stream_id == 0 {
            return add_window_i32(&mut self.conn_send_window, increment as i64);
        }
        let closed = self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id);
        if let Some(slot) = self.streams.slot_of(stream_id) {
            let remote_iws = self.remote_initial_window_size;
            let entry = self.streams.get_slot_mut(slot);
            ensure!(entry.state != StreamState::ReservedRemote, H2Error::ProtocolError);
            let is_reserved_local = entry.state == StreamState::ReservedLocal;
            let eff_send = if is_reserved_local { (entry.send_window as i64) + ((remote_iws as i64) - (entry.recv_window as i64)) } else { entry.send_window as i64 };
            let (was_blocked, b, ready, next) = (eff_send <= 0, entry.prio_bucket(), entry.is_data_ready(), eff_send + (increment as i64));
            if next > MAX_WINDOW_SIZE as i64 {
                self.remove_stream_slot(slot);
                return Err(H2Error::StreamFlowControlError);
            }
            entry.send_window = next as i32;
            if is_reserved_local {
                entry.recv_window = remote_iws as i32;
            }
            if was_blocked && entry.send_window > 0 && matches!(entry.state, StreamState::Open | StreamState::HalfClosedRemote) {
                self.queues.on_window_opened_slot(&mut self.streams, slot, b, ready);
                self.record_window_unblocked(stream_id);
            }
            Ok(())
        } else if closed {
            Ok(())
        } else {
            Err(H2Error::ProtocolError)
        }
    }

    fn finish_or_buffer_headers<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        if end_headers {
            return self.finalize_header_block(stream_id, end_stream, kind, header_block);
        }
        let max_list = self.active_max_header_list_size() as usize;
        let max_wire = max_list.saturating_mul(4).saturating_add(64);
        if header_block.len() > max_wire {
            if matches!(kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(H2Error::HeaderListTooLarge);
        }
        self.scratch.clear();
        let mut hpack = crate::hpack::HpackStreamState::default();
        hpack.total_wire_bytes = header_block.len();
        if let Err(e) = self.hpack.decode_stream_fragment(&mut hpack, header_block, &mut self.scratch, max_list) {
            if matches!(kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(e);
        }
        self.cold_mut().continuation = Some(Box::new(ContinuationState { stream_id, end_stream, kind, frames_seen: 0, hpack }));
        self.flags &= !F_FAST_READY;
        Ok(H2Event::ContinuationPending { stream_id })
    }

    fn handle_push_promise<'a>(&mut self, stream_id: u32, end_headers: bool, promised_stream_id: u32, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        ensure!(self.config.role == H2Role::Client && !self.has_flag(F_LOC_PUSH_DISABLED), H2Error::ProtocolError);
        let assoc_ok = self.is_local_initiated(stream_id) && (self.streams.get(stream_id).is_some_and(|e| matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal)) || self.is_locally_reset(stream_id));
        ensure!(assoc_ok && promised_stream_id != 0 && (promised_stream_id & 1) == 0 && promised_stream_id > self.last_remote_stream_id, H2Error::ProtocolError);
        if !self.is_goaway_refused(promised_stream_id) {
            self.advance_last_remote_stream_id(promised_stream_id, true);
        }
        self.finish_or_buffer_headers(stream_id, false, end_headers, HeaderBlockKind::PushPromise { promised_stream_id }, header_block)
    }

    fn handle_rst_stream(&mut self, stream_id: u32) -> Result<(), H2Error> {
        let removed = self.remove_stream(stream_id);
        ensure!(removed || self.is_known_closed(stream_id) || self.is_goaway_refused(stream_id), H2Error::ProtocolError);
        if !removed && self.cold.is_some() {
            self.clear_stream_cold(stream_id, false);
        }
        self.record_reset(stream_id, false);
        self.record_rst_event()?;
        self.record_control_frame()
    }

    #[cold]
    #[inline(never)]
    fn resolve_request_priority(&mut self, stream_id: u32) -> StreamPriority {
        if let Some(c) = self.cold.as_deref_mut() {
            if let Some(t) = c.timers.as_deref_mut() {
                t.idle_deadline_us = None;
            }
            if let Some(p) = c.pending_priorities.remove(stream_id as u64) {
                return p;
            }
        }
        self.scratch.resolve_priority().unwrap_or(StreamPriority::DEFAULT)
    }

    #[cold]
    #[inline(never)]
    fn mark_ext_connect_cold(&mut self, stream_id: u32, is_wt_session: bool) {
        if let Some(e) = self.streams.get_mut(stream_id) {
            e.set_flag(crate::sched::FLAG_EXT_CONNECT, true);
            if is_wt_session {
                e.set_flag(crate::sched::FLAG_WT_SESSION, true);
                let c = self.cold_mut();
                c.active_wt_sessions = c.active_wt_sessions.saturating_add(1);
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn on_request_headers_cold(&mut self, stream_id: u32) -> StreamPriority {
        if let Some(c) = self.cold.as_deref_mut()
            && c.control_frame_streak > 0
        {
            c.control_frame_streak = c.control_frame_streak.saturating_sub(2);
        }
        self.resolve_request_priority(stream_id)
    }
    #[cold]
    #[inline(never)]
    fn insert_large_in_body_cold(&mut self, stream_id: u32, bt: marbhttp_header_secure::binary_http::BodyTracker) {
        self.cold_mut().large_in_bodies.insert(stream_id as u64, bt);
    }

    #[cold]
    #[inline(never)]
    fn finish_request_headers_slow<'a>(&mut self, stream_id: u32, end_stream: bool, cold_none: bool) -> Result<H2Event<'a>, H2Error> {
        let head = validate_req_cold(&self.scratch, &self.config.header_security)?;
        let (method, is_ext_connect) = (head.request_method(&self.scratch), head.protocol.is_some());
        let is_wt_session = is_ext_connect && head.protocol(&self.scratch).is_some_and(|p| p.eq_ignore_ascii_case(b"webtransport"));
        if is_wt_session && self.config.role == H2Role::Server && self.config.wt_max_sessions > 0 {
            ensure!(self.active_wt_sessions() < self.config.wt_max_sessions, H2Error::MaxConcurrentStreamsExceeded);
        }
        if let Some(cl) = head.content_length {
            ensure!(cl <= self.config.max_body, H2Error::BodyTooLarge);
            if end_stream {
                ensure!(cl == 0, H2Error::ContentLengthMismatch);
            }
        }
        let prio = if cold_none && !self.scratch.has_priority() { StreamPriority::DEFAULT } else { self.on_request_headers_cold(stream_id) };
        let active_iws = if cold_none { self.config.initial_window_size } else { self.active_initial_window_size() };
        let seed = self.stream_hash_seed();
        let large = self.queues.insert_request_stream(
            &mut self.streams,
            stream_id,
            (active_iws, self.remote_initial_window_size),
            (if method == RequestMethod::Connect { u64::MAX } else { self.config.max_body }, head.content_length),
            (end_stream, method, prio),
            seed,
        );
        if let Some(bt) = large {
            self.insert_large_in_body_cold(stream_id, bt);
        }
        self.remote_open_streams += 1;
        if is_ext_connect {
            self.mark_ext_connect_cold(stream_id, is_wt_session);
        }
        Ok(H2Event::RequestHeaders { stream_id, head, end_stream })
    }

    #[inline(always)]
    fn finish_request_headers<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
        let cold_none = self.cold.is_none();
        self.finish_request_headers_fast(stream_id, end_stream, cold_none)
    }

    #[inline]
    fn finish_request_headers_fast<'a>(&mut self, stream_id: u32, end_stream: bool, cold_none: bool) -> Result<H2Event<'a>, H2Error> {
        let Some((hdr_len, cl)) = self.scratch.fast_request_meta_if_valid(&self.config.header_security) else {
            return self.finish_request_headers_slow(stream_id, end_stream, cold_none);
        };
        if let Some(cl) = cl {
            ensure!(cl <= self.config.max_body, H2Error::BodyTooLarge);
            if end_stream {
                ensure!(cl == 0, H2Error::ContentLengthMismatch);
            }
        }
        let prio = if cold_none && !self.scratch.has_priority() { StreamPriority::DEFAULT } else { self.on_request_headers_cold(stream_id) };
        let active_iws = if cold_none { self.config.initial_window_size } else { self.active_initial_window_size() };
        let seed = self.stream_hash_seed();
        let large = self.queues.insert_request_stream(&mut self.streams, stream_id, (active_iws, self.remote_initial_window_size), (self.config.max_body, cl), (end_stream, RequestMethod::Other, prio), seed);
        if let Some(bt) = large {
            self.insert_large_in_body_cold(stream_id, bt);
        }
        self.remote_open_streams += 1;
        Ok(H2Event::RequestHeaders { stream_id, head: self.scratch.build_fast_request_head(hdr_len).into(), end_stream })
    }

    #[inline]
    fn handle_headers_fast<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8], cold_none: bool) -> Result<H2Event<'a>, H2Error> {
        let (ga, max_conc) = if cold_none { (self.local_goaway_last_stream_id, self.config.max_concurrent_streams) } else { (self.effective_local_goaway_encoded(), self.active_max_concurrent_streams()) };
        if (self.flags & (F_SERVER | F_RECOMBINE_COOKIES)) == F_SERVER && end_headers && (stream_id & 1) == 1 && stream_id > self.last_remote_stream_id && ga == GOAWAY_NONE && self.remote_open_streams < max_conc {
            if cold_none {
                self.last_remote_stream_id = stream_id;
            } else {
                self.advance_last_remote_stream_id(stream_id, false);
            }
            let max_list = if cold_none { self.config.max_header_list_size } else { self.active_max_header_list_size() as usize };
            self.hpack.decode_for_conn(header_block, &mut self.scratch, max_list)?;
            return self.finish_request_headers_fast(stream_id, end_stream, cold_none);
        }
        self.handle_headers_slow(stream_id, end_stream, end_headers, header_block)
    }

    #[cold]
    #[inline(never)]
    fn handle_headers_slow<'a>(&mut self, stream_id: u32, end_stream: bool, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let kind = if self.config.role == H2Role::Server && (stream_id & 1) == 1 && stream_id > self.last_remote_stream_id {
            let ga = self.effective_local_goaway_encoded();
            if ga != GOAWAY_NONE && stream_id >= ga {
                if self.is_locally_reset(stream_id) {
                    HeaderBlockKind::Ignored
                } else {
                    HeaderBlockKind::Refused(H2Error::RefusedStream)
                }
            } else if self.remote_open_streams >= self.active_max_concurrent_streams() {
                HeaderBlockKind::Refused(H2Error::MaxConcurrentStreamsExceeded)
            } else {
                self.advance_last_remote_stream_id(stream_id, false);
                HeaderBlockKind::Request
            }
        } else if let Some(entry) = self.streams.get(stream_id) {
            if entry.state == StreamState::ReservedLocal {
                return Err(H2Error::ProtocolError);
            } else if entry.state == StreamState::HalfClosedRemote {
                HeaderBlockKind::Refused(H2Error::StreamClosed)
            } else if entry.state == StreamState::ReservedRemote {
                if self.remote_open_streams >= self.active_max_concurrent_streams() {
                    HeaderBlockKind::Refused(H2Error::MaxConcurrentStreamsExceeded)
                } else {
                    HeaderBlockKind::Response
                }
            } else if self.config.role == H2Role::Client && !entry.headers_received() {
                HeaderBlockKind::Response
            } else {
                ensure!(end_stream && entry.request_method() != RequestMethod::Connect, H2Error::ProtocolError);
                HeaderBlockKind::Trailers
            }
        } else if self.is_known_closed(stream_id) {
            self.closed_stream_error(stream_id).map_or(HeaderBlockKind::Ignored, HeaderBlockKind::Refused)
        } else {
            return Err(H2Error::InvalidStreamId);
        };
        self.finish_or_buffer_headers(stream_id, end_stream, end_headers, kind, header_block)
    }

    fn handle_continuation<'a>(&mut self, stream_id: u32, end_headers: bool, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let max_list = self.active_max_header_list_size() as usize;
        let cont = self.cold.as_deref_mut().and_then(|c| c.continuation.as_mut()).ok_or(H2Error::UnexpectedContinuation)?;
        ensure!(cont.stream_id == stream_id, H2Error::ContinuationRequired);
        cont.frames_seen += 1;
        let max_wire = max_list.saturating_mul(4).saturating_add(64);
        let (kind, frames_seen, new_len) = (cont.kind, cont.frames_seen, cont.hpack.total_wire_bytes.saturating_add(header_block.len()));
        let abort_err = if frames_seen > self.config.max_continuation_frames {
            Some(H2Error::ContinuationLimitExceeded)
        } else if new_len > max_wire {
            Some(H2Error::HeaderListTooLarge)
        } else {
            self.record_control_frame().err()
        };
        if let Some(err) = abort_err {
            if let Some(c) = self.cold.as_deref_mut() {
                c.continuation = None;
            }
            self.scratch.clear();
            self.sync_fast_ready();
            if matches!(kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(err);
        }
        let mut cont = self.cold.as_deref_mut().and_then(|c| c.continuation.take()).ok_or(H2Error::UnexpectedContinuation)?;
        cont.hpack.total_wire_bytes = new_len;
        let dec_res =
            self.hpack.decode_stream_fragment(&mut cont.hpack, header_block, &mut self.scratch, max_list).and_then(|()| if end_headers { self.hpack.finish_stream(&mut cont.hpack, &mut self.scratch) } else { Ok(()) });
        if let Err(err) = dec_res {
            self.sync_fast_ready();
            if matches!(cont.kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(err);
        }
        if !end_headers {
            self.cold_mut().continuation = Some(cont);
            return Ok(H2Event::ContinuationPending { stream_id });
        }
        self.sync_fast_ready();
        self.finalize_decoded_header_block(cont.stream_id, cont.end_stream, cont.kind)
    }

    #[cold]
    #[inline(never)]
    fn finalize_push_promise<'a>(&mut self, stream_id: u32, promised_stream_id: u32) -> Result<H2Event<'a>, H2Error> {
        if self.push_promise_will_cancel(stream_id, promised_stream_id) {
            self.record_control_frame()?;
            self.record_reset(promised_stream_id, true);
            return Ok(H2Event::PushPromiseCancelled { stream_id, promised_stream_id });
        }
        if self.reserved_remote_streams() >= self.max_reserved_remote_streams() {
            return Err(self.record_stream_error(promised_stream_id, H2Error::MaxConcurrentStreamsExceeded));
        }
        let head = match validate_req_cold(&self.scratch, &self.config.header_security) {
            Ok(h) => h,
            Err(e) => {
                return Err(if e.is_stream_error() { self.record_stream_error(promised_stream_id, e) } else { e });
            }
        };
        let method_bytes = head.method.as_slice(self.scratch.buffer());
        if !matches!(method_bytes, b"GET" | b"HEAD") || head.content_length.is_some() || head.protocol.is_some() {
            return Err(self.record_stream_error(promised_stream_id, H2Error::StreamProtocolError));
        }
        let method = if method_bytes == b"HEAD" { RequestMethod::Head } else { RequestMethod::Other };
        let prio = if self.cold.is_none() && !self.scratch.has_priority() { StreamPriority::DEFAULT } else { self.resolve_request_priority(promised_stream_id) };
        self.insert_stream(promised_stream_id, StreamInit { state: StreamState::ReservedRemote, expected: None, out_expected: None, headers_received: false, local_headers_sent: true, method, priority: prio })?;
        let base_local_iws = self.active_initial_window_size() as i32;
        if let Some(e) = self.streams.get_mut(promised_stream_id) {
            e.set_flag(crate::sched::FLAG_PUSHED, true);
            e.send_window = base_local_iws;
        }
        self.cold_mut().reserved_remote_streams = self.cold_mut().reserved_remote_streams.saturating_add(1);
        Ok(H2Event::PushPromise { stream_id, promised_stream_id, head })
    }

    fn finalize_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, kind: HeaderBlockKind, header_block: &[u8]) -> Result<H2Event<'a>, H2Error> {
        let max_list = self.active_max_header_list_size() as usize;
        if let Err(e) = self.hpack.decode_into(header_block, &mut self.scratch, max_list) {
            if matches!(kind, HeaderBlockKind::Response | HeaderBlockKind::Trailers) {
                self.remove_stream(stream_id);
            }
            return Err(e);
        }
        self.finalize_decoded_header_block(stream_id, end_stream, kind)
    }

    #[cold]
    #[inline(never)]
    fn try_recombine_cookies_cold(&mut self, stream_id: u32, kind: HeaderBlockKind) -> Result<(), H2Error> {
        if let Err(err) = self.scratch.recombine_cookies_validated(self.config.header_security.max_headers, super::is_valid_h2_field_value) {
            match kind {
                HeaderBlockKind::Response | HeaderBlockKind::Trailers => self.fail_stream(stream_id, Err(err))?,
                HeaderBlockKind::PushPromise { promised_stream_id } => {
                    return Err(if err.is_stream_error() { self.record_stream_error(promised_stream_id, err) } else { err });
                }
                _ => return Err(err),
            }
        }
        Ok(())
    }

    fn finalize_decoded_header_block<'a>(&mut self, stream_id: u32, end_stream: bool, kind: HeaderBlockKind) -> Result<H2Event<'a>, H2Error> {
        if self.config.recombine_cookies && matches!(kind, HeaderBlockKind::Request | HeaderBlockKind::Response | HeaderBlockKind::Trailers | HeaderBlockKind::PushPromise { .. }) {
            self.try_recombine_cookies_cold(stream_id, kind)?;
        }
        match kind {
            HeaderBlockKind::Ignored => {
                self.record_control_frame()?;
                Ok(H2Event::Ignored { frame_type: FrameType::Headers, stream_id })
            }
            HeaderBlockKind::PushPromise { promised_stream_id } => self.finalize_push_promise(stream_id, promised_stream_id),
            HeaderBlockKind::Refused(err) => {
                if err == H2Error::MaxConcurrentStreamsExceeded {
                    if stream_id > self.last_remote_stream_id {
                        self.advance_last_remote_stream_id(stream_id, true);
                    } else {
                        self.remove_stream(stream_id);
                    }
                } else if err == H2Error::StreamClosed {
                    self.remove_stream(stream_id);
                }
                Err(err)
            }
            HeaderBlockKind::Trailers => {
                let res = validate_h2_trailers(&self.scratch, &self.config.header_security).and_then(|()| self.streams.slot_of(stream_id).map_or(Ok(()), |s| self.finish_stream_in_body(s, stream_id)));
                self.fail_stream(stream_id, res)?;
                self.close_stream_side(stream_id, StreamState::HalfClosedLocal, StreamState::HalfClosedRemote);
                Ok(H2Event::Trailers { stream_id })
            }
            HeaderBlockKind::Request => self.finish_request_headers(stream_id, end_stream),
            HeaderBlockKind::Response => self.finalize_response_block(stream_id, end_stream),
        }
    }

    #[inline]
    fn open_reserved_remote_slot(&mut self, slot: u32) -> Result<(), H2Error> {
        let (local_iws, remote_iws) = (self.active_initial_window_size(), self.remote_initial_window_size);
        let (sid, delta) = {
            let e = self.streams.get_slot_mut(slot);
            let delta = (local_iws as i64) - (e.send_window as i64);
            let next = (e.recv_window as i64) + delta;
            ensure!((i32::MIN as i64..=MAX_WINDOW_SIZE as i64).contains(&next), H2Error::WindowOverflow);
            e.recv_window = next as i32;
            e.send_window = remote_iws as i32;
            e.state = StreamState::HalfClosedLocal;
            (e.sid, delta)
        };
        if delta != 0
            && let Some(w) = self.cold.as_deref_mut().and_then(|c| c.stream_recv_windows.get_mut(sid as u64))
        {
            w.active = ((w.active as i64) + delta).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
        }
        self.dec_reserved_stream(true);
        self.remote_open_streams += 1;
        Ok(())
    }

    #[inline(never)]
    fn finalize_response_block<'a>(&mut self, stream_id: u32, end_stream: bool) -> Result<H2Event<'a>, H2Error> {
        let head = self.fail_stream(stream_id, validate_h2_response(&self.scratch, &self.config.header_security))?;
        if head.status < 200 {
            self.fail_stream(stream_id, if end_stream { Err(H2Error::StreamProtocolError) } else { Ok(()) })?;
            let max_info = self.config.max_informational_responses;
            if let Some(slot) = self.streams.slot_of(stream_id) {
                if self.streams.get_slot(slot).state == StreamState::ReservedRemote {
                    self.open_reserved_remote_slot(slot)?;
                }
                let e = self.streams.get_slot_mut(slot);
                e.informational_count = e.informational_count.saturating_add(1);
                if (e.informational_count as u32) > max_info {
                    self.remove_stream_slot(slot);
                    return Err(H2Error::ControlFrameLimitExceeded);
                }
            }
            self.record_control_frame()?;
            return Ok(H2Event::InformationalResponse { stream_id, head });
        }
        if let Some(slot) = self.streams.slot_of(stream_id) {
            let e = self.streams.get_slot_mut(slot);
            let tunnel = e.request_method() == RequestMethod::Connect
                && if head.status < 300 {
                    true
                } else {
                    e.flags &= !FLAG_METHOD_MASK;
                    e.set_flag(crate::sched::FLAG_EXT_CONNECT, false);
                    false
                };
            if tunnel && head.content_length.is_some() {
                self.remove_stream_slot(slot);
                return Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
            }
            let expected = expected_response_body_len(head.status, head.content_length, e.request_method());
            let max_body = if tunnel { u64::MAX } else { self.config.max_body };
            if let Err(err) = self.set_stream_in_body_expected(slot, stream_id, expected, max_body).and_then(|()| if end_stream { self.finish_stream_in_body(slot, stream_id) } else { Ok(()) }) {
                self.remove_stream_slot(slot);
                return Err(err);
            }
            let e = self.streams.get_slot_mut(slot);
            e.set_flag(crate::sched::FLAG_HEADERS_RECV, true);
            if e.state == StreamState::ReservedRemote {
                if end_stream {
                    self.remove_stream_slot(slot);
                    self.record_clean_completion();
                } else {
                    self.open_reserved_remote_slot(slot)?;
                }
            } else if end_stream {
                self.close_stream_side_slot(slot, StreamState::HalfClosedLocal, StreamState::HalfClosedRemote);
            }
        }
        if let Some(c) = self.cold.as_deref_mut() {
            c.control_frame_streak = c.control_frame_streak.saturating_sub(2);
        }
        Ok(H2Event::Response { stream_id, head, end_stream })
    }

    #[inline(always)]
    fn consume_conn_recv_window(&mut self, conn_win: i32, flow_len: i32, release_bytes: u32) {
        (self.conn_recv_window, self.last_data_flow_len) = (conn_win - flow_len, flow_len as u32);
        if release_bytes != 0 {
            let c = self.cold_mut();
            c.pending_conn_release = c.pending_conn_release.saturating_add(release_bytes);
        }
    }
    #[cold]
    #[inline(never)]
    fn reject_data_slot(&mut self, slot: u32, conn_win: i32, flow_len: i32, err: H2Error) -> H2Error {
        self.consume_conn_recv_window(conn_win, flow_len, flow_len.max(0) as u32);
        self.remove_stream_slot(slot);
        err
    }
    #[cold]
    #[inline(never)]
    fn finish_data_remove(&mut self, slot: u32) {
        let keep_capsules = self.streams.get_slot(slot).is_ext_connect();
        self.remove_stream_slot_inner(slot, keep_capsules);
        self.record_clean_completion();
    }

    #[cold]
    #[inline(never)]
    fn handle_data_guard_err(&mut self, slot: u32, conn_win: i32, flow_len: i32) -> H2Error {
        let entry = self.streams.get_slot(slot);
        if matches!(entry.state, StreamState::ReservedLocal | StreamState::ReservedRemote) {
            return H2Error::ProtocolError;
        }
        if flow_len > 0 && flow_len > conn_win {
            return H2Error::FlowControlError;
        }
        if entry.state == StreamState::HalfClosedRemote {
            return self.reject_data_slot(slot, conn_win, flow_len, H2Error::StreamClosed);
        }
        if !entry.headers_received() {
            return H2Error::ProtocolError;
        }
        self.reject_data_slot(slot, conn_win, flow_len, H2Error::StreamFlowControlError)
    }

    #[cold]
    #[inline(never)]
    fn record_short_data_frame(&mut self, len: usize) -> Result<(), H2Error> {
        if len == 0 {
            return self.record_control_frame();
        }
        let budget = self.effective_data_frame_budget();
        if budget == 0 {
            return Ok(());
        }
        let overhead = (super::DATA_FRAME_OVERHEAD_THRESHOLD - len) as u32;
        let c = self.cold_mut();
        c.data_frame_overhead = c.data_frame_overhead.saturating_add(overhead);
        c.small_data_bytes = c.small_data_bytes.saturating_add(len as u32);
        ensure!(c.data_frame_overhead <= budget, H2Error::DataFrameBudgetExceeded);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn on_data_cold(&mut self, len: usize) {
        if let Some(c) = self.cold.as_deref_mut() {
            if len >= super::DATA_FRAME_OVERHEAD_THRESHOLD {
                if c.control_frame_streak > 0 {
                    c.control_frame_streak = c.control_frame_streak.saturating_sub((len >> 6) as u32);
                }
                if c.data_frame_overhead > 0 {
                    c.data_frame_overhead = c.data_frame_overhead.saturating_sub(len.min(u32::MAX as usize) as u32);
                }
                c.small_data_bytes = 0;
            }
            if let Some(t) = c.timers.as_deref_mut() {
                t.bdp.record_bytes(len);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn record_pad_release_cold(&mut self, stream_id: u32, pad_bytes: u32) {
        let c = self.cold_mut();
        let next = c.stream_pending_release.get(stream_id as u64).copied().unwrap_or(0).saturating_add(pad_bytes);
        c.stream_pending_release.insert(stream_id as u64, next);
    }

    #[cold]
    #[inline(never)]
    fn push_large_or_unbounded_data_cold(&mut self, slot: u32, stream_id: u32, len: usize, end_stream: bool) -> Result<bool, H2Error> {
        if self.streams.get_slot(slot).is_large_in_body() {
            self.push_stream_in_body(slot, stream_id, len)?;
            if end_stream {
                self.finish_stream_in_body(slot, stream_id)?;
            }
        }
        if end_stream {
            let e = self.streams.get_slot_mut(slot);
            if e.state == StreamState::HalfClosedLocal {
                return Ok(true);
            }
            e.state = StreamState::HalfClosedRemote;
        }
        Ok(false)
    }

    #[inline]
    fn handle_data_fast<'a>(&mut self, stream_id: u32, end_stream: bool, data: &'a [u8], flow_len: i32, pad_bytes: u32, cold_none: bool) -> Result<H2Event<'a>, H2Error> {
        let conn_win = self.conn_recv_window;
        if let Some((slot, entry)) = self.streams.get_mut_with_slot_nonzero(stream_id) {
            if (entry.state == StreamState::HalfClosedRemote) | !entry.headers_received() | ((flow_len > 0) & (flow_len > conn_win.min(entry.recv_window))) {
                return Err(self.handle_data_guard_err(slot, conn_win, flow_len));
            }
            entry.recv_window -= flow_len;
            let remove_slot = if entry.is_inline_bounded_body() {
                if let Err(e) = entry.push_bounded_inline(data.len(), end_stream) {
                    return Err(self.reject_data_slot(slot, conn_win, flow_len, e));
                }
                if end_stream {
                    if entry.state == StreamState::HalfClosedLocal {
                        true
                    } else {
                        entry.state = StreamState::HalfClosedRemote;
                        false
                    }
                } else {
                    false
                }
            } else {
                match self.push_large_or_unbounded_data_cold(slot, stream_id, data.len(), end_stream) {
                    Ok(rm) => rm,
                    Err(e) => return Err(self.reject_data_slot(slot, conn_win, flow_len, e)),
                }
            };
            if pad_bytes != 0 {
                self.record_pad_release_cold(stream_id, pad_bytes);
            }
            self.consume_conn_recv_window(conn_win, flow_len, pad_bytes);
            if remove_slot {
                self.finish_data_remove(slot);
            } else if !end_stream && data.len() < super::DATA_FRAME_OVERHEAD_THRESHOLD {
                self.record_short_data_frame(data.len())?;
            }
            if !cold_none {
                self.on_data_cold(data.len());
            }
            return Ok(H2Event::Data { stream_id, data, end_stream });
        }
        self.handle_data_closed(stream_id, conn_win, flow_len)
    }

    #[cold]
    #[inline(never)]
    fn handle_data_closed<'a>(&mut self, stream_id: u32, conn_win: i32, flow_len: i32) -> Result<H2Event<'a>, H2Error> {
        let goaway_refused = self.is_goaway_refused(stream_id);
        ensure!(self.is_known_closed(stream_id) || goaway_refused, H2Error::ProtocolError);
        ensure!(flow_len == 0 || flow_len <= conn_win, H2Error::FlowControlError);
        self.consume_conn_recv_window(conn_win, flow_len, flow_len.max(0) as u32);
        if !goaway_refused && let Some(err) = self.closed_stream_error(stream_id) {
            return Err(err);
        }
        self.record_control_frame()?;
        Ok(H2Event::Ignored { frame_type: FrameType::Data, stream_id })
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        encode_frame,
        webtransport::{encode_wt_capsule, WebTransportConfig, WebTransportSession, WtCapsule},
        Frame, H2Config, H2Connection, H2Error, H2Role, HpackEncoder,
    };
    use alloc::vec::Vec;

    fn wt_connect_frame(sid: u32) -> Vec<u8> {
        let mut enc = HpackEncoder::default();
        let mut blk = Vec::new();
        enc.encode_into(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"wt.example"), (b":path", b"/wt")], &mut blk);
        let mut wire = Vec::new();
        encode_frame(&Frame::Headers { stream_id: sid, end_stream: false, end_headers: true, priority: None, header_block: &blk, pad_len: 0 }, &mut wire).unwrap();
        wire
    }

    #[test]
    fn server_enforces_advertised_wt_max_sessions_cap() {
        let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_wt_max_sessions(1));
        srv.feed_frame(&wt_connect_frame(1)).unwrap();
        assert_eq!(srv.active_wt_sessions(), 1);
        assert_eq!(srv.feed_frame(&wt_connect_frame(3)), Err(H2Error::MaxConcurrentStreamsExceeded));
        assert_eq!(srv.active_wt_sessions(), 1);
        // Closing stream 1 decrements active_wt_sessions so stream 5 is accepted.
        let mut rst = Vec::new();
        encode_frame(&Frame::RstStream { stream_id: 1, error_code: crate::ErrorCode::Cancel }, &mut rst).unwrap();
        srv.feed_frame(&rst).unwrap();
        assert_eq!(srv.active_wt_sessions(), 0);
        srv.feed_frame(&wt_connect_frame(5)).unwrap();
        assert_eq!(srv.active_wt_sessions(), 1);
    }

    #[test]
    fn feed_wt_capsule_data_cleans_up_stream_and_preserves_wt_error() {
        let mut srv = H2Connection::new(H2Config::new().with_require_preface(false).with_wt_max_sessions(4));
        srv.feed_frame(&wt_connect_frame(1)).unwrap();
        let mut sess = WebTransportSession::new(H2Role::Server, WebTransportConfig::new().with_initial_max_data(4));
        // First capsule violates session flow control (5 > 4), followed by a truncated malformed capsule in the same chunk.
        let mut chunk = Vec::new();
        encode_wt_capsule(&WtCapsule::Stream { stream_id: 0, data: b"12345", fin: false }, &mut chunk).unwrap();
        chunk.extend_from_slice(&[0x40]); // truncated varint at EOF
        let err = srv.feed_wt_capsule_data(1, &mut sess, &chunk, true, |_| {}).unwrap_err();
        assert_eq!(err, H2Error::FlowControlError);
        assert_eq!(srv.active_wt_sessions(), 0);
        assert_eq!(srv.stream_state(1), crate::StreamState::Closed);
    }
}
