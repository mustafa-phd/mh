//! PING-RTT BDP auto-tuning and RFC 9113 §6.9.2 overflow-safe receive-window scaling.

use crate::{
    error::H2Error,
    frame::{encode_frame, encode_settings, Frame, Setting, SettingId, DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE},
    sched::StreamTable,
};
use marbhttp_header_secure::{binary_http::write_atomic, ByteSink};
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BdpState {
    ping_sent_us: u64,
    ping_opaque: [u8; 8],
    ping_in_flight: bool,
    bytes_since_ping: u64,
    last_rtt_us: Option<u64>,
}
impl BdpState {
    #[inline]
    pub(crate) fn start_ping(&mut self, now_us: u64, opaque: [u8; 8]) {
        (self.ping_sent_us, self.ping_opaque, self.ping_in_flight, self.bytes_since_ping) = (now_us, opaque, true, 0);
    }
    #[inline]
    pub(crate) fn record_bytes(&mut self, len: usize) {
        if self.ping_in_flight {
            self.bytes_since_ping = self.bytes_since_ping.saturating_add(len as u64);
        }
    }
    #[inline]
    pub(crate) const fn match_ack(&self, opaque: [u8; 8]) -> Option<(u64, u64)> {
        if self.ping_in_flight && u64::from_ne_bytes(self.ping_opaque) == u64::from_ne_bytes(opaque) {
            Some((self.ping_sent_us, self.bytes_since_ping))
        } else {
            None
        }
    }
    #[inline]
    pub(crate) fn complete_ack(&mut self, sent_us: u64, now_us: u64) {
        (self.ping_in_flight, self.last_rtt_us) = (false, Some(now_us.saturating_sub(sent_us).max(1)));
    }
    #[inline]
    pub(crate) const fn is_in_flight(&self) -> bool {
        self.ping_in_flight
    }
    #[inline]
    pub(crate) const fn last_rtt_us(&self) -> Option<u64> {
        self.last_rtt_us
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnWindowSnapshot {
    pub(crate) current_target: u32,
    pub(crate) announced: bool,
    pub(crate) active_window: u32,
    pub(crate) recv_window: i32,
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnWindowPlan {
    pub(crate) clamped: u32,
    pub(crate) increment: u32,
}
#[inline]
pub(crate) fn compute_bdp_target(bytes: u64, cur: u32, cap: u32) -> Option<u32> {
    (bytes >= (cur as u64).saturating_mul(2) / 3 && cur < cap).then(|| bytes.saturating_mul(2).max((cur as u64).saturating_mul(2)).min(cap as u64) as u32)
}
#[inline]
pub(crate) fn plan_conn_window_update(target: u32, s: ConnWindowSnapshot) -> ConnWindowPlan {
    let clamped = target.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
    let max_inc = (MAX_WINDOW_SIZE as i32 - s.recv_window).max(0) as u32;
    let increment = if !s.announced {
        (clamped - DEFAULT_INITIAL_WINDOW_SIZE).min(max_inc)
    } else if clamped > s.active_window {
        (clamped - s.active_window).min(max_inc)
    } else {
        0
    };
    ConnWindowPlan { clamped, increment }
}
#[cold]
#[inline(never)]
pub(crate) fn clamp_stream_window_target(desired: u32, base_iws: u32, active_iws: u32, table: &mut StreamTable) -> u32 {
    let (clamped, pending_delta, mut max_w, mut min_w, mut has_active) = (desired.min(MAX_WINDOW_SIZE), (base_iws as i64) - (active_iws as i64), i64::MIN, i64::MAX, false);
    let _ = table.try_for_each_mut(|e| {
        let w = (e.recv_window as i64) + pending_delta;
        (max_w, min_w, has_active) = (max_w.max(w), min_w.min(w), true);
        Ok(())
    });
    if !has_active {
        return clamped;
    }
    let d = (clamped as i64) - (base_iws as i64);
    if d > 0 {
        (base_iws as i64 + d.min((MAX_WINDOW_SIZE as i64 - max_w).max(0))) as u32
    } else if d < 0 {
        (base_iws as i64 - (-d).min((min_w - (i32::MIN as i64)).max(0))) as u32
    } else {
        base_iws
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct BdpAckPlan {
    pub(crate) conn: Option<ConnWindowPlan>,
    pub(crate) stream_iws: Option<u32>,
}
impl BdpAckPlan {
    #[inline]
    pub(crate) fn compute(bytes: u64, max_window: u32, snap: ConnWindowSnapshot, stream_scale: Option<(u32, u32)>, table: &mut StreamTable) -> Self {
        let cap = max_window.clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE);
        let mut conn_target = compute_bdp_target(bytes, snap.current_target, cap);
        let stream_iws = stream_scale.and_then(|(b, a)| {
            let safe = clamp_stream_window_target(compute_bdp_target(bytes, b, cap)?, b, a, table);
            (safe > b).then_some(safe)
        });
        if let Some(st) = stream_iws
            && conn_target.is_none()
            && st > snap.current_target
        {
            conn_target = Some(st.min(cap));
        }
        Self { conn: conn_target.map(|t| plan_conn_window_update(t, snap)), stream_iws }
    }
    #[inline]
    pub(crate) fn write_frames(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<(), H2Error> {
        if self.conn.is_none() && self.stream_iws.is_none() {
            return Ok(());
        }
        write_atomic(out, |out| -> Result<(), H2Error> {
            if let Some(c) = self.conn
                && c.increment > 0
            {
                encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: c.increment }, out)?;
            }
            if let Some(st) = self.stream_iws {
                encode_settings(&[Setting { id: SettingId::InitialWindowSize, value: st }], out)?;
            }
            Ok(())
        })
        .map(|_| ())
    }
    #[inline]
    pub(crate) const fn effective_target(&self) -> Option<u32> {
        match self.conn {
            Some(c) => Some(c.clamped),
            None => self.stream_iws,
        }
    }
}
