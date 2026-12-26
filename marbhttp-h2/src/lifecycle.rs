//! Sans-IO connection lifecycle: timers, keep-alive probing, graceful shutdown, connection rotation, BDP auto-tuning, and receive-window coalescing.

use crate::{
    bdp::{clamp_stream_window_target, plan_conn_window_update, BdpAckPlan, BdpState, ConnWindowPlan, ConnWindowSnapshot},
    conn::{H2Connection, H2Role, StreamState, F_CONN_WIN_ANNOUNCED, GOAWAY_NONE, MAX_PENDING_LOCAL_SETTINGS},
    error::{ErrorCode, H2Error},
    frame::{encode_frame, Frame, Setting, SettingId, MAX_WINDOW_SIZE, STREAM_ID_MASK},
    sched::next_seed32,
};
use marbhttp_header_secure::{binary_http::write_atomic, ByteSink};

#[derive(Clone, Copy, Debug)]
pub(crate) enum PendingReply {
    SettingsAck,
    PingAck([u8; 8]),
    RstStream(u32, ErrorCode),
    GoAway(u32, ErrorCode, &'static [u8]),
    ConnWindowUpdate,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamRecvWindow {
    pub(crate) target: u32,
    pub(crate) active: u32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TimerState {
    pub(crate) bdp: BdpState,
    pub(crate) last_now_us: Option<u64>,
    pub(crate) rst_bucket_last_us: Option<u64>,
    pub(crate) rst_refill_rem_us: u64,
    pub(crate) settings_deadline_us: Option<u64>,
    pub(crate) keep_alive_next_probe_us: Option<u64>,
    pub(crate) keep_alive_ping_deadline_us: Option<u64>,
    pub(crate) keep_alive_opaque: [u8; 8],
    pub(crate) keep_alive_seq: u64,
    pub(crate) last_peer_ping_us: Option<u64>,
    pub(crate) ping_strikes: u32,
    pub(crate) reset_ping_strikes: bool,
    pub(crate) idle_deadline_us: Option<u64>,
    pub(crate) max_age_deadline_us: Option<u64>,
    pub(crate) max_age_grace_deadline_us: Option<u64>,
    pub(crate) max_age_armed: bool,
    pub(crate) rotation_ping_seq: u64,
    pub(crate) graceful_shutdown_ping: Option<[u8; 8]>,
    pub(crate) graceful_shutdown_deadline_us: Option<u64>,
    pub(crate) bdp_ping_seq: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PendingLocalSettings {
    pub(crate) header_table_size_min: Option<usize>,
    pub(crate) header_table_size: Option<usize>,
    pub(crate) max_frame_size: Option<u32>,
    pub(crate) max_concurrent_streams: Option<u32>,
    pub(crate) max_header_list_size: Option<usize>,
    pub(crate) initial_window_size: Option<(u32, u32, u32)>,
    pub(crate) enable_push: Option<bool>,
}

impl H2Connection {
    #[doc = "Phase 1 of RFC 9113 §6.8 graceful shutdown: sends `GOAWAY(2^31 - 1, NO_ERROR)` + `PING` and arms automatic Phase-2 `GOAWAY` on matching `PING ACK` or fallback timeout."]
    pub fn begin_graceful_shutdown(&mut self, ping_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let prev = self.local_goaway_last_stream_id;
        let prev_deadlines = self.timers().map(|t| (t.idle_deadline_us, t.max_age_deadline_us));
        let written = write_atomic(out, |out| self.send_goaway(STREAM_ID_MASK, ErrorCode::NoError, &[], out).and_then(|_| self.send_ping(ping_data, false, out)).map(|_| ())).inspect_err(|_| {
            self.local_goaway_last_stream_id = prev;
            if let (Some((idle_dl, age_dl)), Some(t)) = (prev_deadlines, self.timers_mut_existing()) {
                (t.idle_deadline_us, t.max_age_deadline_us) = (idle_dl, age_dl);
            }
        })?;
        let timeout = self.config.graceful_shutdown_timeout_us;
        let t = self.timers_mut();
        t.graceful_shutdown_ping = Some(ping_data);
        t.graceful_shutdown_deadline_us = if timeout > 0 { t.last_now_us.map(|now| now.saturating_add(timeout)) } else { None };
        Ok(written)
    }
    #[doc = "Phase 2 of RFC 9113 §6.8 graceful shutdown: sends `GOAWAY(last_remote_stream_id, NO_ERROR)`."]
    pub fn finish_graceful_shutdown(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let w = self.send_goaway(self.last_remote_stream_id, ErrorCode::NoError, &[], out)?;
        if let Some(t) = self.timers_mut_existing() {
            (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us) = (None, None);
        }
        Ok(w)
    }
    pub_getters! {
        #[inline] is_drained(&self) -> bool => self.local_goaway_last_stream_id != GOAWAY_NONE && (self.local_goaway_last_stream_id - 1) < STREAM_ID_MASK && self.active_stream_count() == 0, "Returns `true` when a final `GOAWAY` has been sent and all active streams have drained.";
        #[inline] last_rtt_us(&self) -> Option<u64> => self.timers().and_then(|t| t.bdp.last_rtt_us()), "Returns the most recent PING-RTT sample in microseconds recorded by [`Self::on_bdp_ping_ack`].";
        #[inline] stream_recv_window_target(&self, stream_id: u32) -> Option<u32> => { self.streams.get(stream_id)?; Some(self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| w.target)).unwrap_or(self.active_initial_window_size)) }, "Returns the active receive-window target for `stream_id` (per-stream override if set, otherwise active `SETTINGS_INITIAL_WINDOW_SIZE`), or `None` if not active.";
    }
    #[inline(always)]
    fn keep_alive_probing_enabled(&self) -> bool {
        self.config.keep_alive_interval_us > 0 && (self.config.keep_alive_while_idle || self.active_stream_count() > 0)
    }
    #[doc = "Returns the earliest active sans-IO timer deadline in microseconds (`SETTINGS ACK`, graceful-shutdown fallback, keep-alive `PING`, or connection rotation), if any."]
    #[inline]
    pub fn next_timeout_us(&self) -> Option<u64> {
        let t = self.timers()?;
        let ka_probe = if self.keep_alive_probing_enabled() { t.keep_alive_next_probe_us } else { None };
        let idle = if self.active_stream_count() == 0 && self.local_goaway_last_stream_id == GOAWAY_NONE { t.idle_deadline_us } else { None };
        let max_age = if self.local_goaway_last_stream_id == GOAWAY_NONE { t.max_age_deadline_us } else { None };
        let grace = if !self.is_drained() { t.max_age_grace_deadline_us } else { None };
        [t.settings_deadline_us, t.graceful_shutdown_deadline_us, t.keep_alive_ping_deadline_us, ka_probe, idle, max_age, grace].into_iter().flatten().min()
    }
    #[doc = "Records peer/transport activity at `now_us`, updating the monotonic clock, refilling the Rapid Reset token bucket, and resetting the idle keep-alive probe and idle rotation deadlines when configured."]
    #[inline]
    pub fn record_activity(&mut self, now_us: u64) {
        let now = self.note_now_us(now_us);
        let (interval, is_srv, idle_us, no_goaway, empty) =
            (self.config.keep_alive_interval_us, self.config.role == H2Role::Server, self.config.max_connection_idle_us, self.local_goaway_last_stream_id == GOAWAY_NONE, self.active_stream_count() == 0);
        if interval > 0 || (is_srv && idle_us > 0 && empty && no_goaway) {
            let t = self.timers_mut();
            if interval > 0 && t.keep_alive_ping_deadline_us.is_none() {
                t.keep_alive_next_probe_us = Some(now.saturating_add(interval));
            }
            if is_srv && idle_us > 0 && empty && no_goaway {
                t.idle_deadline_us = Some(now.saturating_add(idle_us));
            }
        }
    }
    #[doc = "Drives sans-IO `SETTINGS ACK` timeout, Phase-2 graceful-shutdown fallback, keep-alive `PING` probing/ACK timeout, and server idle/max-age connection rotation at `now_us`, writing any emitted frames into `out`."]
    pub fn poll_timers(&mut self, now_us: u64, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let now = self.note_now_us(now_us);
        let (s_to, ka_int, ka_to) = (self.config.settings_ack_timeout_us, self.config.keep_alive_interval_us, self.config.keep_alive_timeout_us);
        if s_to > 0 {
            if self.pending_settings_acks() > 0 {
                let dl = *self.timers_mut().settings_deadline_us.get_or_insert_with(|| now.saturating_add(s_to));
                ensure!(now < dl, H2Error::SettingsTimeout);
            } else if let Some(t) = self.timers_mut_existing() {
                t.settings_deadline_us = None;
            }
        }
        let ka_ping_dl = self.timers().and_then(|t| t.keep_alive_ping_deadline_us);
        if let Some(dl) = ka_ping_dl {
            ensure!(now < dl, H2Error::KeepAliveTimeout);
        }
        if self.is_drained() {
            if let Some(t) = self.timers_mut_existing() {
                t.max_age_grace_deadline_us = None;
            }
        } else if let Some(dl) = self.timers().and_then(|t| t.max_age_grace_deadline_us) {
            ensure!(now < dl, H2Error::ConnectionAgeGraceExpired);
        }
        let do_shutdown = self.timers().and_then(|t| t.graceful_shutdown_deadline_us).is_some_and(|dl| now >= dl);
        let do_max_age = !do_shutdown && self.local_goaway_last_stream_id == GOAWAY_NONE && self.timers().and_then(|t| t.max_age_deadline_us).is_some_and(|dl| now >= dl);
        let do_idle = !do_shutdown && !do_max_age && self.local_goaway_last_stream_id == GOAWAY_NONE && self.active_stream_count() == 0 && self.timers().and_then(|t| t.idle_deadline_us).is_some_and(|dl| now >= dl);
        let ka_probe = if ka_ping_dl.is_none() && self.keep_alive_probing_enabled() {
            let probe_at = *self.timers_mut().keep_alive_next_probe_us.get_or_insert_with(|| now.saturating_add(ka_int));
            if now >= probe_at {
                let seq = self.timers().map_or(0, |t| t.keep_alive_seq).wrapping_add(1);
                Some((seq, (0x4B41_0000_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes()))
            } else {
                None
            }
        } else {
            if ka_ping_dl.is_none()
                && ka_int > 0
                && let Some(t) = self.timers_mut_existing()
            {
                t.keep_alive_next_probe_us = Some(now.saturating_add(ka_int));
            }
            None
        };
        if !do_shutdown && !do_max_age && !do_idle && ka_probe.is_none() {
            return Ok(0);
        }
        let prev_goaway = self.local_goaway_last_stream_id;
        let prev_gs = self.timers().map(|t| (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us, t.idle_deadline_us, t.max_age_deadline_us, t.max_age_grace_deadline_us, t.rotation_ping_seq));
        let rot_ping = if do_max_age {
            let seq = self.timers().map_or(0, |t| t.rotation_ping_seq).wrapping_add(1);
            Some((seq, (0x4147_4500_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes()))
        } else {
            None
        };
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if do_shutdown || do_idle {
                self.finish_graceful_shutdown(out)?;
            } else if let Some((_, opaque)) = rot_ping {
                self.begin_graceful_shutdown(opaque, out)?;
            }
            if let Some((_, opaque)) = ka_probe {
                self.send_ping(opaque, false, out)?;
            }
            Ok(())
        })
        .inspect_err(|_| {
            self.local_goaway_last_stream_id = prev_goaway;
            if let (Some((ping, dl, idle_dl, age_dl, grace_dl, rot_seq)), Some(t)) = (prev_gs, self.timers_mut_existing()) {
                (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us, t.idle_deadline_us, t.max_age_deadline_us, t.max_age_grace_deadline_us, t.rotation_ping_seq) = (ping, dl, idle_dl, age_dl, grace_dl, rot_seq);
            }
        })?;
        if let Some((seq, _)) = rot_ping {
            let grace = self.config.max_connection_age_grace_us;
            let t = self.timers_mut();
            t.rotation_ping_seq = seq;
            (t.max_age_deadline_us, t.idle_deadline_us) = (None, None);
            if grace > 0 {
                t.max_age_grace_deadline_us = Some(now.saturating_add(grace));
            }
        }
        if let Some((seq, opaque)) = ka_probe {
            let t = self.timers_mut();
            t.keep_alive_seq = seq;
            (t.keep_alive_opaque, t.keep_alive_ping_deadline_us, t.keep_alive_next_probe_us) = (opaque, (ka_to > 0).then(|| now.saturating_add(ka_to)), (ka_to == 0).then(|| now.saturating_add(ka_int)));
        }
        Ok(written)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn on_streams_empty_cold(&mut self) {
        let is_drained = self.is_drained();
        let (is_srv, idle_us, no_goaway) = (self.config.role == H2Role::Server, self.config.max_connection_idle_us, self.local_goaway_last_stream_id == GOAWAY_NONE);
        if let Some(t) = self.timers_mut_existing() {
            if is_drained {
                t.max_age_grace_deadline_us = None;
            } else if is_srv
                && idle_us > 0
                && no_goaway
                && let Some(now) = t.last_now_us
            {
                t.idle_deadline_us = Some(now.saturating_add(idle_us));
            }
        }
    }
    #[inline]
    pub(crate) fn note_now_us(&mut self, now_us: u64) -> u64 {
        let (s_to, gs_to, is_srv, idle_us, age_us, jitter_pct, active_cnt, no_goaway) = (
            self.config.settings_ack_timeout_us,
            self.config.graceful_shutdown_timeout_us,
            self.config.role == H2Role::Server,
            self.config.max_connection_idle_us,
            self.config.max_connection_age_us,
            self.config.max_connection_age_jitter_pct.min(50),
            self.active_stream_count(),
            self.local_goaway_last_stream_id == GOAWAY_NONE,
        );
        let explicit_seed = self.streams.hash_seed();
        let c = self.cold_mut();
        let has_pending_settings = !c.pending_local_settings.is_empty();
        let t = c.timers_mut();
        let now = t.last_now_us.map_or(now_us, |p| p.max(now_us));
        t.last_now_us = Some(now);
        if s_to > 0 && has_pending_settings && t.settings_deadline_us.is_none() {
            t.settings_deadline_us = Some(now.saturating_add(s_to));
        }
        if gs_to > 0 && t.graceful_shutdown_ping.is_some() && t.graceful_shutdown_deadline_us.is_none() {
            t.graceful_shutdown_deadline_us = Some(now.saturating_add(gs_to));
        }
        if is_srv && age_us > 0 && !t.max_age_armed {
            t.max_age_armed = true;
            if no_goaway {
                let dur = if jitter_pct == 0 {
                    age_us
                } else {
                    let max_j = ((age_us as u128) * (jitter_pct as u128)) / 100;
                    let seed = if explicit_seed != 0 {
                        let mut x = explicit_seed ^ 0x9E37_79B9_7F4A_7C15;
                        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                        (x ^ (x >> 31)) as u32
                    } else {
                        next_seed32()
                    };
                    let off = if max_j == 0 { 0 } else { (((seed & 0x7FFF_FFFF) as u128) % (max_j + 1)) as u64 };
                    if (seed & 0x8000_0000) != 0 {
                        age_us.saturating_sub(off)
                    } else {
                        age_us.saturating_add(off)
                    }
                };
                t.max_age_deadline_us = Some(now.saturating_add(dur));
            }
        }
        if is_srv && idle_us > 0 && active_cnt == 0 && no_goaway && t.idle_deadline_us.is_none() {
            t.idle_deadline_us = Some(now.saturating_add(idle_us));
        }
        if self.rst_stream_count > 0 {
            self.refill_rst_bucket();
        }
        now
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn refill_rst_bucket(&mut self) {
        let (cap, win) = (self.config.max_rst_stream_per_conn, self.config.rst_stream_window_us);
        if self.rst_stream_count == 0 || cap == 0 || win == 0 {
            return;
        }
        let Some(c) = self.cold.as_deref_mut() else { return };
        let Some(t) = c.timers.as_deref_mut() else { return };
        let Some(now) = t.last_now_us else { return };
        let Some(last) = t.rst_bucket_last_us else {
            t.rst_bucket_last_us = Some(now);
            return;
        };
        let elapsed = now.saturating_sub(last);
        if elapsed == 0 {
            return;
        }
        let total = (elapsed as u128).saturating_mul(cap as u128).saturating_add(t.rst_refill_rem_us as u128);
        let refilled = total / (win as u128);
        t.rst_bucket_last_us = Some(now);
        if refilled >= self.rst_stream_count as u128 {
            (self.rst_stream_count, c.clean_stream_completions, t.rst_refill_rem_us) = (0, 0, 0);
        } else {
            self.rst_stream_count -= refilled as u32;
            t.rst_refill_rem_us = (total % (win as u128)) as u64;
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn record_rst_event(&mut self) -> Result<(), H2Error> {
        if self.rst_stream_count > 0 {
            self.refill_rst_bucket();
        }
        if self.rst_stream_count == 0
            && let Some(t) = self.timers_mut_existing()
        {
            (t.rst_bucket_last_us, t.rst_refill_rem_us) = (t.last_now_us, 0);
        }
        self.rst_stream_count = self.rst_stream_count.saturating_add(1);
        ensure!(self.rst_stream_count <= self.config.max_rst_stream_per_conn, H2Error::RapidResetLimitExceeded);
        Ok(())
    }
    #[inline]
    pub(crate) fn push_pending_local_settings(&mut self, pending: PendingLocalSettings) {
        let s_to = self.config.settings_ack_timeout_us;
        let c = self.cold_mut();
        c.pending_local_settings.push_back(pending);
        if s_to > 0
            && let Some(t) = c.timers.as_deref_mut()
            && t.settings_deadline_us.is_none()
            && let Some(now) = t.last_now_us
        {
            t.settings_deadline_us = Some(now.saturating_add(s_to));
        }
    }
    #[inline]
    fn effective_stream_initial_window_size(&self) -> u32 {
        self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().rev().find_map(|p| p.initial_window_size.map(|(_, _, f)| f))).unwrap_or(self.active_initial_window_size)
    }
    #[doc = "Resizes local `SETTINGS_INITIAL_WINDOW_SIZE` safely within RFC 9113 §6.9.2 bounds, emitting a `SETTINGS` frame when changed."]
    pub fn set_stream_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let base = self.effective_stream_initial_window_size();
        let safe = clamp_stream_window_target(target, base, self.active_initial_window_size, &self.streams);
        if safe == base {
            Ok(0)
        } else {
            self.send_settings(&[Setting { id: SettingId::InitialWindowSize, value: safe }], out)
        }
    }
    #[doc = "Resizes an individual active stream's receive-window target at runtime (`0..=2^31 - 1`), emitting a stream `WINDOW_UPDATE` on growth or absorbing shrinkage during [`Self::release_capacity`]."]
    pub fn set_stream_recv_window_size(&mut self, stream_id: u32, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        ensure!(stream_id != 0, H2Error::ProtocolError);
        let (recv_window, can_recv) = {
            let e = self.active_stream_mut(stream_id)?;
            (e.recv_window, matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal))
        };
        let clamped = target.min(MAX_WINDOW_SIZE);
        let active = self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| w.active)).unwrap_or(self.active_initial_window_size);
        let pending_peak_delta =
            self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().filter_map(|p| p.initial_window_size.map(|(_, hi, _)| (hi as i64) - (self.active_initial_window_size as i64))).max()).unwrap_or(0).max(0);
        let effective_recv = (recv_window as i64) + pending_peak_delta;
        let max_inc = ((MAX_WINDOW_SIZE as i64) - effective_recv).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
        let inc = if can_recv && clamped > active { (clamped - active).min(max_inc) } else { 0 };
        let written = if inc > 0 { encode_frame(&Frame::WindowUpdate { stream_id, increment: inc }, out)? } else { 0 };
        if inc > 0
            && let Some(e) = self.streams.get_mut(stream_id)
        {
            e.recv_window = ((recv_window as i64) + (inc as i64)) as i32;
        }
        self.cold_mut().stream_recv_windows.insert(stream_id as u64, StreamRecvWindow { target: clamped, active: active + inc });
        Ok(written)
    }
    #[inline]
    fn commit_conn_window_update(&mut self, plan: ConnWindowPlan) {
        let cur_active = self.active_conn_recv_window();
        if !self.has_flag(F_CONN_WIN_ANNOUNCED) {
            self.conn_recv_window = ((self.conn_recv_window as i64) + (plan.clamped as i64) - (cur_active as i64)).clamp(0, MAX_WINDOW_SIZE as i64) as i32;
            self.cold_mut().active_conn_recv_window = plan.clamped;
            self.flags |= F_CONN_WIN_ANNOUNCED;
        } else if plan.increment > 0 {
            self.conn_recv_window += plan.increment as i32;
            self.cold_mut().active_conn_recv_window = cur_active + plan.increment;
        }
        self.config.initial_connection_window_size = plan.clamped;
        if self.config.window_update_threshold > 0 {
            self.config.window_update_threshold = (plan.clamped / 2).max(1);
        }
    }
    #[inline]
    fn conn_window_snapshot(&self) -> ConnWindowSnapshot {
        ConnWindowSnapshot { current_target: self.config.initial_connection_window_size, announced: self.has_flag(F_CONN_WIN_ANNOUNCED), active_window: self.active_conn_recv_window(), recv_window: self.conn_recv_window }
    }
    #[doc = "Resizes the connection receive-window target at runtime (`65_535..=2^31 - 1`), emitting a `WINDOW_UPDATE` if increased."]
    pub fn set_conn_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let plan = plan_conn_window_update(target, self.conn_window_snapshot());
        let w = if plan.increment > 0 { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: plan.increment }, out)? } else { 0 };
        self.commit_conn_window_update(plan);
        Ok(w)
    }
    /// Sends a `PING` probe to start a PING-RTT BDP measurement window at `now_us`.
    ///
    /// ```
    /// use marbhttp_h2::{H2Config, H2Connection};
    /// let mut conn = H2Connection::new(H2Config::new());
    /// let mut wire = Vec::new();
    /// assert_eq!(conn.send_bdp_ping(1_000, *b"bdp00001", &mut wire).unwrap(), 17);
    /// assert_eq!(conn.on_bdp_ping_ack(*b"bdp00001", 6_000, 1_048_576, &mut wire).unwrap(), None);
    /// ```
    pub fn send_bdp_ping(&mut self, now_us: u64, opaque_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let now = self.note_now_us(now_us);
        let w = self.send_ping(opaque_data, false, out)?;
        self.timers_mut().bdp.start_ping(now, opaque_data);
        Ok(w)
    }
    #[doc = "Transactionally processes a matching `PING ACK` at `now_us` for BDP auto-tuning up to `max_window`."]
    pub fn on_bdp_ping_ack(&mut self, opaque_data: [u8; 8], now_us: u64, max_window: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<Option<u32>, H2Error> {
        let now = self.note_now_us(now_us);
        let Some((ping_sent_us, bytes)) = self.timers().and_then(|t| t.bdp.match_ack(opaque_data)) else { return Ok(None) };
        let plan = BdpAckPlan::compute(
            bytes,
            max_window,
            self.conn_window_snapshot(),
            self.config.bdp_auto_tune_stream_window.then(|| (self.effective_stream_initial_window_size(), self.active_initial_window_size)),
            &self.streams,
        );
        if plan.stream_iws.is_some() {
            ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        }
        plan.write_frames(out)?;
        if let Some(c) = plan.conn {
            self.commit_conn_window_update(c);
        }
        if let Some(st) = plan.stream_iws {
            self.push_pending_local_settings(PendingLocalSettings { initial_window_size: Some((st, st, st)), ..PendingLocalSettings::default() });
        }
        if let Some(t) = self.timers_mut_existing() {
            t.bdp.complete_ack(ping_sent_us, now);
        }
        Ok(plan.effective_target())
    }
    #[doc = "Replenishes the connection (`stream_id == 0`) or stream receive flow-control window."]
    pub fn replenish_recv_window(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        ensure!(increment != 0 && increment <= MAX_WINDOW_SIZE, H2Error::WindowOverflow);
        let cur = if stream_id == 0 { self.conn_recv_window } else { self.active_stream_mut(stream_id)?.recv_window };
        ensure!((cur as i64) + (increment as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
        self.apply_recv_window_inc(stream_id, increment);
        Ok(())
    }
    #[doc = "Transactionally releases `consumed` bytes of received `DATA` capacity, emitting coalesced `WINDOW_UPDATE` frames once [`crate::H2Config::window_update_threshold`] is reached."]
    pub fn release_capacity(&mut self, stream_id: u32, consumed: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.release_capacity_inner(stream_id, consumed, self.config.window_update_threshold, out)
    }
    #[doc = "Flushes all accumulated coalesced receive-window bytes for the connection (and optional `stream_id`) into `out`."]
    pub fn flush_window_updates(&mut self, stream_id: Option<u32>, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.release_capacity_inner(stream_id.unwrap_or(0), 0, 0, out)
    }
    #[inline(always)]
    fn plan_window_release(total: u32, active: u32, target: u32, threshold: u32) -> (u32, u32, bool) {
        let absorb = total.min(active.saturating_sub(target));
        let replenish = total - absorb;
        let eff_thresh = if threshold == 0 { 0 } else { threshold.min(((active - absorb) / 2).max(1)) };
        (absorb, replenish, replenish > 0 && (eff_thresh == 0 || replenish >= eff_thresh))
    }
    pub(crate) fn release_capacity_inner(&mut self, stream_id: u32, consumed: u32, threshold: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        let active_conn = self.active_conn_recv_window();
        let (absorb, replenish_conn, emit_conn) = Self::plan_window_release(self.pending_conn_release().saturating_add(consumed), active_conn, self.config.initial_connection_window_size, threshold);
        let (stream_can_recv, total_stream, stream_win) = if stream_id != 0 {
            self.streams.get(stream_id).map_or((false, 0, 0), |e| {
                let ok = matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal);
                (ok, if ok { e.pending_release.saturating_add(consumed) } else { 0 }, e.recv_window as i64)
            })
        } else {
            (false, 0, 0)
        };
        let (stream_target, stream_active) = if stream_can_recv {
            self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| (w.target, w.active))).unwrap_or((self.active_initial_window_size, self.active_initial_window_size))
        } else {
            (self.active_initial_window_size, self.active_initial_window_size)
        };
        let (stream_absorb, replenish_stream, want_stream) = Self::plan_window_release(total_stream, stream_active, stream_target, threshold);
        let emit_stream = stream_can_recv && want_stream;
        ensure!(!emit_conn || (replenish_conn <= MAX_WINDOW_SIZE && (self.conn_recv_window as i64) + (replenish_conn as i64) <= MAX_WINDOW_SIZE as i64), H2Error::WindowOverflow);
        ensure!(!emit_stream || (replenish_stream <= MAX_WINDOW_SIZE && stream_win + (replenish_stream as i64) <= MAX_WINDOW_SIZE as i64), H2Error::WindowOverflow);
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if emit_conn {
                encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: replenish_conn }, out)?;
            }
            if emit_stream {
                encode_frame(&Frame::WindowUpdate { stream_id, increment: replenish_stream }, out)?;
            }
            Ok(())
        })?;
        if absorb > 0 {
            self.cold_mut().active_conn_recv_window = active_conn - absorb;
        }
        if emit_conn {
            self.conn_recv_window += replenish_conn as i32;
            if let Some(c) = self.cold.as_deref_mut() {
                c.pending_conn_release = 0;
            }
        } else if replenish_conn > 0 || self.cold.is_some() {
            self.cold_mut().pending_conn_release = replenish_conn;
        }
        if stream_absorb > 0
            && let Some(c) = self.cold.as_deref_mut()
            && let Some(w) = c.stream_recv_windows.get_mut(stream_id as u64)
        {
            w.active = w.active.saturating_sub(stream_absorb);
        }
        if stream_can_recv && let Some(e) = self.streams.get_mut(stream_id) {
            if emit_stream {
                (e.recv_window, e.pending_release) = (e.recv_window + replenish_stream as i32, 0);
            } else {
                e.pending_release = replenish_stream;
            }
        }
        Ok(written)
    }
}
