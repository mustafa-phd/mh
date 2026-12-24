//! PING-RTT BDP auto-tuning and RFC 9113 §6.9.2 overflow-safe connection & stream
//! receive-window scaling.

use marbhttp_header_secure::binary_http::write_atomic;
use marbhttp_header_secure::ByteSink;

use crate::error::H2Error;
use crate::frame::{encode_frame, encode_settings, Frame, Setting, SettingId, DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE};
use crate::sched::StreamTable;

compact_items! {
    /// Per-connection PING-RTT BDP measurement state (stored in cold connection state).
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct BdpState {
        ping_sent_us: u64,
        ping_opaque: [u8; 8],
        ping_in_flight: bool,
        bytes_since_ping: u64,
        last_rtt_us: Option<u64>,
    }
    impl BdpState {
        #[inline] pub(crate) fn start_ping(&mut self, now_us: u64, opaque_data: [u8; 8]) {
            (self.ping_sent_us, self.ping_opaque, self.ping_in_flight, self.bytes_since_ping) = (now_us, opaque_data, true, 0);
        }
        #[inline] pub(crate) fn record_bytes(&mut self, len: usize) {
            if self.ping_in_flight { self.bytes_since_ping = self.bytes_since_ping.saturating_add(len as u64); }
        }
        #[inline] pub(crate) const fn match_ack(&self, opaque_data: [u8; 8]) -> Option<(u64, u64)> {
            if self.ping_in_flight && u64::from_ne_bytes(self.ping_opaque) == u64::from_ne_bytes(opaque_data) {
                Some((self.ping_sent_us, self.bytes_since_ping))
            } else { None }
        }
        #[inline] pub(crate) fn complete_ack(&mut self, ping_sent_us: u64, now_us: u64) {
            self.ping_in_flight = false;
            self.last_rtt_us = Some(now_us.saturating_sub(ping_sent_us).max(1));
        }
        #[inline] pub(crate) const fn last_rtt_us(&self) -> Option<u64> { self.last_rtt_us }
    }

    /// Snapshot of current connection receive-window state for BDP / resize planning.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct ConnWindowSnapshot {
        pub(crate) current_target: u32,
        pub(crate) announced: bool,
        pub(crate) active_window: u32,
        pub(crate) recv_window: i64,
    }

    /// Planned connection-level receive-window adjustment.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct ConnWindowPlan {
        pub(crate) clamped: u32,
        pub(crate) increment: u32,
    }

    /// Single source of truth for BDP saturation scaling: doubles the window (or `2 * bytes`) up to `cap` once `bytes >= 2/3 * current`.
    #[inline] pub(crate) fn compute_bdp_target(bytes: u64, current: u32, cap: u32) -> Option<u32> {
        if bytes >= (current as u64).saturating_mul(2) / 3 && current < cap {
            Some((bytes.saturating_mul(2).max((current as u64).saturating_mul(2))).min(cap as u64) as u32)
        } else { None }
    }

    /// Computes a connection receive-window update plan clamped to `65_535..=MAX_WINDOW_SIZE` without overflowing `conn_recv_window`.
    #[inline] pub(crate) fn plan_conn_window_update(target: u32, snap: ConnWindowSnapshot) -> ConnWindowPlan {
        let clamped = target.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
        let increment = if !snap.announced {
            clamped - DEFAULT_INITIAL_WINDOW_SIZE
        } else if clamped > snap.active_window {
            let delta = clamped - snap.active_window;
            let max_add = (MAX_WINDOW_SIZE as i64 - snap.recv_window).max(0) as u32;
            delta.min(max_add)
        } else { 0 };
        ConnWindowPlan { clamped, increment }
    }

    /// Clamps a desired `SETTINGS_INITIAL_WINDOW_SIZE` target so applying it (after any in-flight `base_iws`) cannot overflow or underflow any active stream's receive window (RFC 9113 §6.9.2).
    #[cold] #[inline(never)] pub(crate) fn clamp_stream_window_target(desired: u32, base_iws: u32, active_iws: u32, table: &mut StreamTable) -> u32 {
        let clamped = desired.min(MAX_WINDOW_SIZE);
        let pending_delta = (base_iws as i64) - (active_iws as i64);
        let (mut max_win, mut min_win, mut has_active) = (i64::MIN, i64::MAX, false);
        let _ = table.try_for_each_mut(|e| {
            let w = (e.recv_window as i64) + pending_delta;
            (max_win, min_win, has_active) = (max_win.max(w), min_win.min(w), true);
            Ok(())
        });
        if !has_active { return clamped; }
        let delta = (clamped as i64) - (base_iws as i64);
        if delta > 0 {
            let max_add = (MAX_WINDOW_SIZE as i64 - max_win).max(0);
            (base_iws as i64 + delta.min(max_add)) as u32
        } else if delta < 0 {
            let max_sub = (min_win - (i32::MIN as i64)).max(0);
            (base_iws as i64 - (-delta).min(max_sub)) as u32
        } else { base_iws }
    }

    /// Transactional emission plan for a BDP `PING ACK` update (connection `WINDOW_UPDATE` and optional stream `SETTINGS`).
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct BdpAckPlan {
        pub(crate) conn: Option<ConnWindowPlan>,
        pub(crate) stream_iws: Option<u32>,
    }
    impl BdpAckPlan {
        /// Computes the combined connection and optional stream window scaling plan for a BDP `PING ACK`.
        #[inline] pub(crate) fn compute(bytes: u64, max_window: u32, snap: ConnWindowSnapshot, stream_scale: Option<(u32, u32)>, table: &mut StreamTable) -> Self {
            let cap = max_window.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
            let mut conn_target = compute_bdp_target(bytes, snap.current_target, cap);
            let stream_iws = stream_scale.and_then(|(base_iws, active_iws)| {
                let desired = compute_bdp_target(bytes, base_iws, cap)?;
                let safe = clamp_stream_window_target(desired, base_iws, active_iws, table);
                (safe > base_iws).then_some(safe)
            });
            if let Some(st) = stream_iws { if conn_target.is_none() && st > snap.current_target { conn_target = Some(st.min(cap)); } }
            Self { conn: conn_target.map(|t| plan_conn_window_update(t, snap)), stream_iws }
        }
        /// Emits all planned frames atomically into `out`, rolling back `out` on `BufferTooSmall`.
        #[inline] pub(crate) fn write_frames(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
            if self.conn.is_none() && self.stream_iws.is_none() { return Ok(()); }
            write_atomic(out, |out| -> Result<(), H2Error> {
                if let Some(c) = self.conn { if c.increment > 0 { encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: c.increment }, out)?; } }
                if let Some(st) = self.stream_iws { encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: st }], out)?; }
                Ok(())
            })?;
            Ok(())
        }
        #[inline] pub(crate) const fn effective_target(&self) -> Option<u32> {
            match self.conn { Some(c) => Some(c.clamped), None => self.stream_iws }
        }
    }
}
