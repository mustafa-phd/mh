//! Sans-IO connection lifecycle: timers, keep-alive probing, graceful shutdown, connection rotation, PING-RTT BDP auto-tuning, and receive-window coalescing.

use crate::{
    conn::{H2Connection, H2Role, StreamState, F_CONN_WIN_ANNOUNCED, GOAWAY_NONE, MAX_PENDING_LOCAL_SETTINGS},
    error::{ErrorCode, H2Error},
    frame::{encode_frame, encode_frame_inner, encode_settings, Frame, Setting, SettingId, DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE, STREAM_ID_MASK},
    sched::{next_seed32, StreamTable},
};
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, write_atomic},
    ByteSink,
};

#[derive(Clone, Copy, Debug)]
pub(crate) enum PendingReply {
    SettingsAck,
    PingAck([u8; 8]),
    RstStream(u32, ErrorCode),
    RstStreamAndConnWindowUpdate(u32, ErrorCode),
    GoAway(u32, ErrorCode, &'static [u8]),
    ConnWindowUpdate,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamRecvWindow {
    pub(crate) target: u32,
    pub(crate) active: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BdpState {
    pub(crate) ping_sent_us: Option<u64>,
    pub(crate) ping_opaque: [u8; 8],
    pub(crate) ping_in_flight: bool,
    pub(crate) bytes_since_ping: u64,
    pub(crate) last_rtt_us: Option<u64>,
    pub(crate) srtt_us: Option<u64>,
    pub(crate) peak_bw_bps: u64,
    pub(crate) next_probe_us: u64,
    pub(crate) stable_rounds: u8,
}
impl BdpState {
    #[inline]
    pub(crate) fn record_bytes(&mut self, len: usize) {
        if self.ping_in_flight {
            self.bytes_since_ping = self.bytes_since_ping.saturating_add(len as u64);
        }
    }
    #[inline]
    pub(crate) const fn match_ack(&self, opaque: [u8; 8]) -> Option<(Option<u64>, u64)> {
        if self.ping_in_flight && u64::from_ne_bytes(self.ping_opaque) == u64::from_ne_bytes(opaque) {
            Some((self.ping_sent_us, self.bytes_since_ping))
        } else {
            None
        }
    }
    #[inline]
    pub(crate) fn record_rtt(&mut self, now: Option<u64>, sent: Option<u64>) -> Option<u64> {
        let rtt = now?.saturating_sub(sent?).max(1);
        self.last_rtt_us = Some(rtt);
        self.srtt_us = Some(match self.srtt_us {
            Some(prev) => (prev.saturating_mul(7).saturating_add(rtt) / 8).max(1),
            None => rtt,
        });
        Some(rtt)
    }
    #[inline]
    pub(crate) fn schedule_next_probe(&mut self, now: Option<u64>, grew: bool) {
        self.stable_rounds = if grew { 0 } else { self.stable_rounds.saturating_add(1).min(4) };
        if let Some(now) = now {
            let base = self.srtt_us.unwrap_or(10_000).max(1_000);
            self.next_probe_us = now.saturating_add(base.saturating_mul(1u64 << self.stable_rounds));
        }
    }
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

#[inline]
fn compute_bdp_target(bytes: u64, cur: u32, cap: u32) -> Option<u32> {
    (bytes >= (cur as u64).saturating_mul(2) / 3 && cur < cap).then(|| bytes.saturating_mul(2).max((cur as u64).saturating_mul(2)).min(cap as u64) as u32)
}

#[cold]
#[inline(never)]
fn clamp_stream_window_target(desired: u32, base_iws: u32, active_iws: u32, table: &StreamTable) -> u32 {
    let clamped = desired.min(MAX_WINDOW_SIZE);
    let Some((min_raw, max_raw)) = table.window_bounds(true) else { return clamped };
    let pd = (base_iws as i64) - (active_iws as i64);
    let (min_w, max_w, d) = ((min_raw as i64) + pd, (max_raw as i64) + pd, (clamped as i64) - (base_iws as i64));
    if d > 0 {
        (base_iws as i64 + d.min((MAX_WINDOW_SIZE as i64 - max_w).max(0))) as u32
    } else if d < 0 {
        (base_iws as i64 - (-d).min((min_w - (i32::MIN as i64)).max(0))) as u32
    } else {
        base_iws
    }
}

#[inline(always)]
pub(crate) fn validate_window_inc(cur: i32, inc: u32) -> Result<(), H2Error> {
    ensure!(inc != 0 && inc <= MAX_WINDOW_SIZE && (cur as i64) + (inc as i64) <= MAX_WINDOW_SIZE as i64, H2Error::WindowOverflow);
    Ok(())
}

#[derive(Clone, Copy)]
struct ConnWindowRelease {
    active_conn: u32,
    absorb: u32,
    rep_conn: u32,
    emit_conn: bool,
}

#[inline(always)]
fn plan_window_release(total: u32, active: u32, target: u32, threshold: u32) -> (u32, u32, bool) {
    let absorb = total.min(active.saturating_sub(target));
    let replenish = total - absorb;
    let eff_thresh = if threshold == 0 { 0 } else { threshold.min(((active - absorb) / 2).max(1)) };
    (absorb, replenish, replenish > 0 && (eff_thresh == 0 || replenish >= eff_thresh))
}

impl H2Connection {
    #[doc = "Phase 1 of RFC 9113 §6.8 graceful shutdown: sends `GOAWAY(2^31 - 1, NO_ERROR)` + `PING` and arms automatic Phase-2 `GOAWAY` on matching `PING ACK` or fallback timeout."]
    #[inline(always)]
    pub fn begin_graceful_shutdown(&mut self, ping_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.begin_graceful_shutdown_dyn(ping_data, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn begin_graceful_shutdown_dyn(&mut self, ping_data: [u8; 8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let (prev, prev_dl) = (self.local_goaway_last_stream_id, self.timers().map(|t| (t.idle_deadline_us, t.max_age_deadline_us)));
        let written = write_atomic(out, |out| self.send_goaway_dyn(STREAM_ID_MASK, ErrorCode::NoError, &[], out).and_then(|_| self.send_ping(ping_data, false, out)).map(|_| ())).inspect_err(|_| {
            self.local_goaway_last_stream_id = prev;
            if let (Some((idle_dl, age_dl)), Some(t)) = (prev_dl, self.timers_mut_existing()) {
                (t.idle_deadline_us, t.max_age_deadline_us) = (idle_dl, age_dl);
            }
        })?;
        let timeout = self.config.graceful_shutdown_timeout_us;
        let t = self.timers_mut();
        (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us) = (Some(ping_data), (timeout > 0).then(|| t.last_now_us.map(|now| now.saturating_add(timeout))).flatten());
        Ok(written)
    }
    /// Phase 2 of RFC 9113 §6.8 graceful shutdown: sends `GOAWAY(last_remote_stream_id, NO_ERROR)`.
    #[inline(always)]
    pub fn finish_graceful_shutdown(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.finish_graceful_shutdown_dyn(&mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn finish_graceful_shutdown_dyn(&mut self, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let w = self.send_goaway_dyn(self.last_remote_stream_id, ErrorCode::NoError, &[], out)?;
        if let Some(t) = self.timers_mut_existing() {
            (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us) = (None, None);
        }
        Ok(w)
    }
    pub_getters! {
        #[inline] is_drained(&self) -> bool => { let ga = self.effective_local_goaway_encoded(); ga != GOAWAY_NONE && (ga - 1) < STREAM_ID_MASK && self.active_stream_count() == 0 }, "Returns `true` when a final `GOAWAY` has been sent and all active streams have drained.";
        #[inline] last_rtt_us(&self) -> Option<u64> => self.timers().and_then(|t| t.bdp.last_rtt_us), "Returns the most recent PING-RTT sample in microseconds recorded by [`Self::on_bdp_ping_ack`].";
        #[inline] smoothed_rtt_us(&self) -> Option<u64> => self.timers().and_then(|t| t.bdp.srtt_us), "Returns the EWMA smoothed PING-RTT in microseconds (α = 1/8) recorded by [`Self::on_bdp_ping_ack`].";
        #[inline] stream_recv_window_target(&self, stream_id: u32) -> Option<u32> => { self.streams.get(stream_id)?; Some(self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| w.target)).unwrap_or_else(|| self.active_initial_window_size())) },
            "Returns the active receive-window target for `stream_id` (per-stream override if set, otherwise active `SETTINGS_INITIAL_WINDOW_SIZE`), or `None` if not active.";
    }
    #[inline(always)]
    fn keep_alive_probing_enabled(&self) -> bool {
        self.config.keep_alive_interval_us > 0 && (self.config.keep_alive_while_idle || self.active_stream_count() > 0)
    }
    #[doc = "Returns the earliest active sans-IO timer deadline in microseconds (`SETTINGS ACK`, graceful-shutdown fallback, keep-alive `PING`, or connection rotation), if any."]
    #[inline]
    pub fn next_timeout_us(&self) -> Option<u64> {
        let (t, no_ga) = (self.timers()?, self.effective_local_goaway_encoded() == GOAWAY_NONE);
        [
            t.settings_deadline_us,
            t.graceful_shutdown_deadline_us,
            t.keep_alive_ping_deadline_us,
            t.keep_alive_next_probe_us.filter(|_| self.keep_alive_probing_enabled()),
            t.idle_deadline_us.filter(|_| no_ga && self.active_stream_count() == 0),
            t.max_age_deadline_us.filter(|_| no_ga),
            t.max_age_grace_deadline_us.filter(|_| !self.is_drained()),
        ]
        .into_iter()
        .flatten()
        .min()
    }
    #[doc = "Records peer/transport activity at `now_us`, updating the monotonic clock, refilling the Rapid Reset token bucket, and resetting the idle keep-alive probe and idle rotation deadlines when configured."]
    #[inline]
    pub fn record_activity(&mut self, now_us: u64) {
        let now = self.note_now_us(now_us);
        let (interval, set_idle, idle_us) = (
            self.config.keep_alive_interval_us,
            self.config.role == H2Role::Server && self.config.max_connection_idle_us > 0 && self.active_stream_count() == 0 && self.effective_local_goaway_encoded() == GOAWAY_NONE,
            self.config.max_connection_idle_us,
        );
        if interval > 0 || set_idle {
            let t = self.timers_mut();
            if interval > 0 && t.keep_alive_ping_deadline_us.is_none() {
                t.keep_alive_next_probe_us = Some(now.saturating_add(interval));
            }
            if set_idle {
                t.idle_deadline_us = Some(now.saturating_add(idle_us));
            }
        }
    }
    #[doc = "Drives sans-IO `SETTINGS ACK` timeout, Phase-2 graceful-shutdown fallback, keep-alive `PING` probing/ACK timeout, and server idle/max-age connection rotation at `now_us`, writing any emitted frames into `out`."]
    #[inline(always)]
    pub fn poll_timers(&mut self, now_us: u64, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.poll_timers_dyn(now_us, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn poll_timers_dyn(&mut self, now_us: u64, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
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
        let t_ref = self.timers();
        let ka_ping_dl = t_ref.and_then(|t| t.keep_alive_ping_deadline_us);
        ensure!(ka_ping_dl.is_none_or(|dl| now < dl), H2Error::KeepAliveTimeout);
        if self.is_drained() {
            if let Some(t) = self.timers_mut_existing() {
                t.max_age_grace_deadline_us = None;
            }
        } else {
            ensure!(t_ref.and_then(|t| t.max_age_grace_deadline_us).is_none_or(|dl| now < dl), H2Error::ConnectionAgeGraceExpired);
        }
        let no_ga = self.effective_local_goaway_encoded() == GOAWAY_NONE;
        let t_ref = self.timers();
        let do_shutdown = t_ref.and_then(|t| t.graceful_shutdown_deadline_us).is_some_and(|dl| now >= dl);
        let do_max_age = !do_shutdown && no_ga && t_ref.and_then(|t| t.max_age_deadline_us).is_some_and(|dl| now >= dl);
        let do_idle = !do_shutdown && !do_max_age && no_ga && self.active_stream_count() == 0 && t_ref.and_then(|t| t.idle_deadline_us).is_some_and(|dl| now >= dl);
        let ka_probe = if ka_ping_dl.is_none() && self.keep_alive_probing_enabled() {
            let probe_at = *self.timers_mut().keep_alive_next_probe_us.get_or_insert_with(|| now.saturating_add(ka_int));
            (now >= probe_at).then(|| {
                let seq = self.timers().map_or(0, |t| t.keep_alive_seq).wrapping_add(1);
                (seq, (0x4B41_0000_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes())
            })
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
        let rot_ping = do_max_age.then(|| {
            let seq = self.timers().map_or(0, |t| t.rotation_ping_seq).wrapping_add(1);
            (seq, (0x4147_4500_0000_0000u64 | (seq & 0x0000_FFFF_FFFF_FFFF)).to_be_bytes())
        });
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if do_shutdown || do_idle {
                self.finish_graceful_shutdown_dyn(out)?;
            } else if let Some((_, opaque)) = rot_ping {
                self.begin_graceful_shutdown_dyn(opaque, out)?;
            }
            if let Some((_, opaque)) = ka_probe {
                self.send_ping(opaque, false, out)?;
            }
            Ok(())
        })
        .inspect_err(|_| {
            self.local_goaway_last_stream_id = prev_goaway;
            if let (Some((p, dl, idl, adl, gdl, rseq)), Some(t)) = (prev_gs, self.timers_mut_existing()) {
                (t.graceful_shutdown_ping, t.graceful_shutdown_deadline_us, t.idle_deadline_us, t.max_age_deadline_us, t.max_age_grace_deadline_us, t.rotation_ping_seq) = (p, dl, idl, adl, gdl, rseq);
            }
        })?;
        if let Some((seq, _)) = rot_ping {
            let grace = self.config.max_connection_age_grace_us;
            let t = self.timers_mut();
            (t.rotation_ping_seq, t.max_age_deadline_us, t.idle_deadline_us) = (seq, None, None);
            if grace > 0 {
                t.max_age_grace_deadline_us = Some(now.saturating_add(grace));
            }
        }
        if let Some((seq, opaque)) = ka_probe {
            let t = self.timers_mut();
            (t.keep_alive_seq, t.keep_alive_opaque, t.keep_alive_ping_deadline_us, t.keep_alive_next_probe_us) =
                (seq, opaque, (ka_to > 0).then(|| now.saturating_add(ka_to)), (ka_to == 0).then(|| now.saturating_add(ka_int)));
        }
        Ok(written)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn on_streams_empty_cold(&mut self) {
        if let Some(c) = self.cold.as_deref_mut()
            && !c.stream_pending_release.is_empty()
        {
            c.stream_pending_release.clear();
        }
        let (is_drained, set_idle, idle_us) =
            (self.is_drained(), self.config.role == H2Role::Server && self.config.max_connection_idle_us > 0 && self.effective_local_goaway_encoded() == GOAWAY_NONE, self.config.max_connection_idle_us);
        if let Some(t) = self.timers_mut_existing() {
            if is_drained {
                t.max_age_grace_deadline_us = None;
            } else if set_idle && let Some(now) = t.last_now_us {
                t.idle_deadline_us = Some(now.saturating_add(idle_us));
            }
        }
    }
    #[inline]
    pub(crate) fn note_now_us(&mut self, now_us: u64) -> u64 {
        let (s_to, gs_to, is_srv, idle_us, age_us, jitter_pct, active_cnt, no_goaway, explicit_seed) = (
            self.config.settings_ack_timeout_us,
            self.config.graceful_shutdown_timeout_us,
            self.config.role == H2Role::Server,
            self.config.max_connection_idle_us,
            self.config.max_connection_age_us,
            self.config.max_connection_age_jitter_pct.min(50),
            self.active_stream_count(),
            self.effective_local_goaway_encoded() == GOAWAY_NONE,
            self.stream_hash_seed(),
        );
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
                    let seed = if explicit_seed != 0 { marbhttp_header_secure::_swar::splitmix64_mix(explicit_seed ^ 0x9E37_79B9_7F4A_7C15) as u32 } else { next_seed32() };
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
            (self.rst_stream_count, t.rst_refill_rem_us) = (self.rst_stream_count - refilled as u32, (total % (win as u128)) as u64);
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
        self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().rev().find_map(|p| p.initial_window_size.map(|(_, _, f)| f))).unwrap_or_else(|| self.active_initial_window_size())
    }
    /// Resizes local `SETTINGS_INITIAL_WINDOW_SIZE` safely within RFC 9113 §6.9.2 bounds, emitting a `SETTINGS` frame when changed.
    #[inline(always)]
    pub fn set_stream_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.set_stream_recv_window_target_dyn(target, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn set_stream_recv_window_target_dyn(&mut self, target: u32, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let base = self.effective_stream_initial_window_size();
        let safe = clamp_stream_window_target(target, base, self.active_initial_window_size(), &self.streams);
        if safe == base {
            Ok(0)
        } else {
            self.send_settings_dyn(&[Setting { id: SettingId::InitialWindowSize, value: safe }], out)
        }
    }
    #[doc = "Resizes an individual active stream's receive-window target at runtime (`0..=2^31 - 1`), emitting a stream `WINDOW_UPDATE` on growth or absorbing shrinkage during [`Self::release_capacity`]."]
    #[inline(always)]
    pub fn set_stream_recv_window_size(&mut self, stream_id: u32, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.set_stream_recv_window_size_dyn(stream_id, target, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn set_stream_recv_window_size_dyn(&mut self, stream_id: u32, target: u32, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(stream_id != 0, H2Error::ProtocolError);
        let (recv_window, can_recv) = {
            let e = self.active_stream_mut(stream_id)?;
            (e.recv_window, matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal))
        };
        let clamped = target.min(MAX_WINDOW_SIZE);
        let cur_iws = self.active_initial_window_size();
        let active = self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| w.active)).unwrap_or(cur_iws);
        let pending_peak = self.cold.as_deref().and_then(|c| c.pending_local_settings.iter().filter_map(|p| p.initial_window_size.map(|(_, hi, _)| (hi as i64) - (cur_iws as i64))).max()).unwrap_or(0).max(0);
        let max_inc = ((MAX_WINDOW_SIZE as i64) - ((recv_window as i64) + pending_peak)).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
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
    #[inline(always)]
    fn unannounced_peer_conn_window(&self, cur_active: u32) -> i64 {
        (self.conn_recv_window as i64) - ((cur_active as i64) - (DEFAULT_INITIAL_WINDOW_SIZE as i64))
    }
    #[inline]
    fn plan_conn_window(&self, target: u32) -> (u32, u32) {
        let clamped = target.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
        if !self.has_flag(F_CONN_WIN_ANNOUNCED) {
            let peer_win = self.unannounced_peer_conn_window(self.active_conn_recv_window());
            let max_inc = (MAX_WINDOW_SIZE as i64 - peer_win).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
            (clamped, (clamped - DEFAULT_INITIAL_WINDOW_SIZE).min(max_inc))
        } else {
            let max_inc = (MAX_WINDOW_SIZE as i32 - self.conn_recv_window).max(0) as u32;
            (clamped, clamped.saturating_sub(self.active_conn_recv_window()).min(max_inc))
        }
    }
    #[inline]
    fn commit_conn_window_update(&mut self, clamped: u32, increment: u32) {
        let cur_active = self.active_conn_recv_window();
        if !self.has_flag(F_CONN_WIN_ANNOUNCED) {
            let peer_win = self.unannounced_peer_conn_window(cur_active);
            self.conn_recv_window = (peer_win + (increment as i64)).clamp(i32::MIN as i64, MAX_WINDOW_SIZE as i64) as i32;
            self.cold_mut().active_conn_recv_window = DEFAULT_INITIAL_WINDOW_SIZE + increment;
            self.flags |= F_CONN_WIN_ANNOUNCED;
        } else if increment > 0 {
            self.conn_recv_window += increment as i32;
            self.cold_mut().active_conn_recv_window = cur_active + increment;
        }
        let prev_window = self.config.initial_connection_window_size;
        self.config.initial_connection_window_size = clamped;
        let prev_thresh = self.config.window_update_threshold;
        if prev_thresh > 0 {
            if prev_thresh == 32_768 || prev_thresh == (prev_window / 2).max(1) {
                self.config.window_update_threshold = (clamped / 2).max(1);
            } else if prev_thresh > clamped {
                self.config.window_update_threshold = clamped;
            }
        }
    }
    /// Resizes the connection receive-window target at runtime (`65_535..=2^31 - 1`), emitting a `WINDOW_UPDATE` if increased.
    #[inline(always)]
    pub fn set_conn_recv_window_target(&mut self, target: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.set_conn_recv_window_target_dyn(target, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn set_conn_recv_window_target_dyn(&mut self, target: u32, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let (clamped, inc) = self.plan_conn_window(target);
        let w = if inc > 0 { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: inc }, out)? } else { 0 };
        self.commit_conn_window_update(clamped, inc);
        Ok(w)
    }
    #[inline(never)]
    pub(crate) fn send_bdp_ping_inner(&mut self, now_us: Option<u64>, opaque_data: [u8; 8], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let now = now_us.map(|ts| self.note_now_us(ts));
        let w = self.send_ping(opaque_data, false, out)?;
        let bdp = &mut self.timers_mut().bdp;
        (bdp.ping_sent_us, bdp.ping_opaque, bdp.ping_in_flight, bdp.bytes_since_ping) = (now, opaque_data, true, 0);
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
    #[inline(always)]
    pub fn send_bdp_ping(&mut self, now_us: u64, opaque_data: [u8; 8], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_bdp_ping_inner(Some(now_us), opaque_data, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    pub(crate) fn on_bdp_ping_ack_inner(&mut self, opaque_data: [u8; 8], now_us: Option<u64>, max_window: u32, out: &mut dyn ByteSink) -> Result<Option<u32>, H2Error> {
        let now = now_us.map(|ts| self.note_now_us(ts));
        let Some((ping_sent_us, bytes)) = self.timers().and_then(|t| t.bdp.match_ack(opaque_data)) else { return Ok(None) };
        let cap = max_window.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
        let prev_peak_bw = self.timers().map_or(0, |t| t.bdp.peak_bw_bps);
        let sample_bw = match (now, ping_sent_us) {
            (Some(n), Some(s)) => Some(bytes.saturating_mul(1_000_000) / n.saturating_sub(s).max(1)),
            _ => None,
        };
        let bw_allows_growth = sample_bw.is_none_or(|bw| prev_peak_bw == 0 || bw >= prev_peak_bw.saturating_mul(3) / 4);
        let mut conn_target = bw_allows_growth.then(|| compute_bdp_target(bytes, self.config.initial_connection_window_size, cap)).flatten();
        let stream_iws = (bw_allows_growth && self.config.bdp_auto_tune_stream_window)
            .then(|| {
                let b = self.effective_stream_initial_window_size();
                let safe = clamp_stream_window_target(compute_bdp_target(bytes, b, cap)?, b, self.active_initial_window_size(), &self.streams);
                (safe > b).then_some(safe)
            })
            .flatten();
        if let Some(st) = stream_iws
            && conn_target.is_none()
            && st > self.config.initial_connection_window_size
        {
            conn_target = Some(st.min(cap));
        }
        let conn_plan = conn_target.map(|t| self.plan_conn_window(t));
        if stream_iws.is_some() {
            ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        }
        if conn_plan.is_some() || stream_iws.is_some() {
            write_atomic(out, |out| -> Result<(), H2Error> {
                if let Some((_, inc)) = conn_plan
                    && inc > 0
                {
                    encode_frame_inner(&Frame::WindowUpdate { stream_id: 0, increment: inc }, out)?;
                }
                if let Some(st) = stream_iws {
                    encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: st }], out)?;
                }
                Ok(())
            })?;
        }
        if let Some((clamped, inc)) = conn_plan {
            self.commit_conn_window_update(clamped, inc);
        }
        if let Some(st) = stream_iws {
            self.push_pending_local_settings(PendingLocalSettings { initial_window_size: Some((st, st, st)), ..PendingLocalSettings::default() });
        }
        if let Some(t) = self.timers_mut_existing() {
            t.bdp.ping_in_flight = false;
            t.bdp.record_rtt(now, ping_sent_us);
            if let Some(bw) = sample_bw {
                t.bdp.peak_bw_bps = t.bdp.peak_bw_bps.max(bw);
            }
            t.bdp.schedule_next_probe(now, conn_plan.is_some() || stream_iws.is_some());
        }
        Ok(conn_plan.map(|(c, _)| c).or(stream_iws))
    }
    /// Transactionally processes a matching `PING ACK` at `now_us` for BDP auto-tuning up to `max_window`.
    #[inline(always)]
    pub fn on_bdp_ping_ack(&mut self, opaque_data: [u8; 8], now_us: u64, max_window: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<Option<u32>, H2Error> {
        self.on_bdp_ping_ack_inner(opaque_data, Some(now_us), max_window, &mut as_dyn_sink(out))
    }
    /// Replenishes the connection (`stream_id == 0`) or stream receive flow-control window.
    pub fn replenish_recv_window(&mut self, stream_id: u32, increment: u32) -> Result<(), H2Error> {
        self.validate_recv_window_inc(stream_id, increment)?;
        self.apply_recv_window_inc(stream_id, increment);
        Ok(())
    }
    #[doc = "Transactionally releases `consumed` bytes of received `DATA` capacity, emitting coalesced `WINDOW_UPDATE` frames once [`crate::H2Config::window_update_threshold`] is reached."]
    #[inline(always)]
    pub fn release_capacity(&mut self, stream_id: u32, consumed: u32, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.release_capacity_inner(stream_id, consumed, self.config.window_update_threshold, &mut as_dyn_sink(out))
    }
    /// Flushes all accumulated coalesced receive-window bytes for the connection (and optional `stream_id`) into `out`.
    #[inline(always)]
    pub fn flush_window_updates(&mut self, stream_id: Option<u32>, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.release_capacity_inner(stream_id.unwrap_or(0), 0, 0, &mut as_dyn_sink(out))
    }
    #[inline]
    fn plan_conn_window_release(&self, consumed: u32, threshold: u32) -> Result<ConnWindowRelease, H2Error> {
        let active_conn = self.active_conn_recv_window();
        let (absorb, rep_conn, emit_conn) = plan_window_release(self.pending_conn_release().saturating_add(consumed), active_conn, self.config.initial_connection_window_size, threshold);
        if emit_conn {
            validate_window_inc(self.conn_recv_window, rep_conn)?;
        }
        Ok(ConnWindowRelease { active_conn, absorb, rep_conn, emit_conn })
    }
    #[inline]
    fn commit_conn_window_release(&mut self, plan: ConnWindowRelease) {
        if plan.absorb > 0 {
            self.cold_mut().active_conn_recv_window = plan.active_conn - plan.absorb;
        }
        if plan.emit_conn {
            self.conn_recv_window += plan.rep_conn as i32;
            if let Some(c) = self.cold.as_deref_mut() {
                c.pending_conn_release = 0;
            }
        } else if plan.rep_conn > 0 || self.cold.is_some() {
            self.cold_mut().pending_conn_release = plan.rep_conn;
        }
    }
    #[inline(never)]
    pub(crate) fn release_capacity_inner(&mut self, stream_id: u32, consumed: u32, threshold: u32, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let conn_plan = self.plan_conn_window_release(consumed, threshold)?;
        let cur_pending = self.cold.as_deref().and_then(|c| c.stream_pending_release.get(stream_id as u64).copied()).unwrap_or(0);
        let (can_recv, tot_s, s_win) = self.streams.get(stream_id).filter(|_| stream_id != 0).map_or((false, 0, 0), |e| {
            let ok = matches!(e.state, StreamState::Open | StreamState::HalfClosedLocal);
            (ok, if ok { cur_pending.saturating_add(consumed) } else { 0 }, e.recv_window)
        });
        let cur_iws = self.active_initial_window_size();
        let (s_tgt, s_act) = can_recv.then(|| self.cold.as_deref().and_then(|c| c.stream_recv_windows.get(stream_id as u64).map(|w| (w.target, w.active)))).flatten().unwrap_or((cur_iws, cur_iws));
        let (s_absorb, rep_s, want_s) = plan_window_release(tot_s, s_act, s_tgt, threshold);
        let emit_s = can_recv && want_s;
        if emit_s {
            validate_window_inc(s_win, rep_s)?;
        }
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            if conn_plan.emit_conn {
                encode_frame_inner(&Frame::WindowUpdate { stream_id: 0, increment: conn_plan.rep_conn }, out)?;
            }
            if emit_s {
                encode_frame_inner(&Frame::WindowUpdate { stream_id, increment: rep_s }, out)?;
            }
            Ok(())
        })?;
        self.commit_conn_window_release(conn_plan);
        self.replenish_data_frame_overhead(consumed);
        if s_absorb > 0
            && let Some(w) = self.cold.as_deref_mut().and_then(|c| c.stream_recv_windows.get_mut(stream_id as u64))
        {
            w.active = w.active.saturating_sub(s_absorb);
        }
        if can_recv && let Some(e) = self.streams.get_mut(stream_id) {
            if emit_s {
                e.recv_window += rep_s as i32;
            }
            if !emit_s && rep_s > 0 {
                self.cold_mut().stream_pending_release.insert(stream_id as u64, rep_s);
            } else if let Some(c) = self.cold.as_deref_mut()
                && !c.stream_pending_release.is_empty()
            {
                c.stream_pending_release.remove(stream_id as u64);
            }
        }
        Ok(written)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_rst_and_conn_window_update(&mut self, stream_id: u32, error_code: ErrorCode, out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        let conn_plan = self.plan_conn_window_release(0, 0)?;
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            encode_frame_inner(&Frame::RstStream { stream_id, error_code }, out)?;
            if conn_plan.emit_conn {
                encode_frame_inner(&Frame::WindowUpdate { stream_id: 0, increment: conn_plan.rep_conn }, out)?;
            }
            Ok(())
        })?;
        self.record_reset(stream_id, true);
        self.commit_conn_window_release(conn_plan);
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use crate::{H2Config, H2Connection};
    use alloc::vec::Vec;

    #[test]
    fn custom_window_update_threshold_is_preserved_across_resize() {
        let mut conn = H2Connection::new(H2Config::new().with_window_update_threshold(4096));
        let mut wire = Vec::new();
        conn.set_conn_recv_window_target(262_144, &mut wire).unwrap();
        assert_eq!(conn.config().window_update_threshold, 4096);
        conn.set_conn_recv_window_target(65_535, &mut wire).unwrap();
        assert_eq!(conn.config().window_update_threshold, 4096);
    }
}
