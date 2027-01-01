//! RFC 9113 §6.5 `SETTINGS` negotiation, transactional ACK application, and peer header-table-size tracking.

use super::{
    H2Connection, H2Role, DEFAULT_MAX_SETTINGS_ENTRIES, DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS, F_CONN_WIN_ANNOUNCED, F_HAS_REM_MAX_CONCURRENT, F_HAS_REM_MAX_HDR_LIST, F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL,
    F_LOC_PUSH_DISABLED, F_LOC_SETTINGS_SENT, F_REM_EXT_CONNECT, F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL, F_REM_PUSH_DISABLED, MAX_LOCAL_SETTINGS_COUNT, MAX_PENDING_LOCAL_SETTINGS,
};
use crate::{
    error::H2Error,
    frame::{encode_frame, encode_settings_parts_with_dyn, Frame, Setting, SettingId, DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE, MIN_MAX_FRAME_SIZE},
    hpack::DEFAULT_HEADER_TABLE_SIZE,
    lifecycle::PendingLocalSettings,
    sched::SmallBuf,
};
use marbhttp_header_secure::{
    binary_http::{as_dyn_sink, write_atomic},
    ByteSink,
};

#[inline(always)]
fn track_min_final(min_slot: &mut Option<usize>, final_slot: &mut Option<usize>, val: usize) {
    *min_slot = Some(min_slot.map_or(val, |m| m.min(val)));
    *final_slot = Some(val);
}

#[inline(always)]
fn update_connect_protocol(flag: &mut bool, val: u32) -> Result<(), H2Error> {
    ensure!(val <= 1 && (val == 1 || !*flag), H2Error::ProtocolError);
    *flag |= val == 1;
    Ok(())
}

#[inline(always)]
fn update_immutable_bool_setting(slot: &mut Option<bool>, val: u32) -> Result<(), H2Error> {
    ensure!(val <= 1, H2Error::ProtocolError);
    let b = val == 1;
    if let Some(prev) = *slot {
        ensure!(prev == b, H2Error::ProtocolError);
    } else {
        *slot = Some(b);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct RemoteSettingsState {
    pub(crate) mcs: Option<u32>,
    pub(crate) iws: u32,
    pub(crate) mfs: u32,
    pub(crate) mhls: Option<u32>,
    pub(crate) ecp: bool,
    pub(crate) nrp: Option<bool>,
    pub(crate) enable_push: Option<bool>,
    pub(crate) peer_hts: usize,
    pub(crate) hts_min: Option<usize>,
    pub(crate) hts_final: Option<usize>,
    pub(crate) hts_shrunk: bool,
}

impl RemoteSettingsState {
    #[inline]
    pub(crate) const fn default_initial() -> Self {
        Self {
            mcs: None,
            iws: DEFAULT_INITIAL_WINDOW_SIZE,
            mfs: MIN_MAX_FRAME_SIZE,
            mhls: None,
            ecp: false,
            nrp: None,
            enable_push: None,
            peer_hts: DEFAULT_HEADER_TABLE_SIZE,
            hts_min: None,
            hts_final: None,
            hts_shrunk: false,
        }
    }
    #[inline(always)]
    pub(crate) fn apply_setting(&mut self, s: Setting, eff_enc_hts: usize, check_enable_push_client: bool) -> Result<(), H2Error> {
        match s.id {
            SettingId::HeaderTableSize => {
                let (peer_sz, capped) = (s.value as usize, (s.value as usize).min(eff_enc_hts));
                self.hts_shrunk |= peer_sz < self.peer_hts;
                self.peer_hts = peer_sz;
                track_min_final(&mut self.hts_min, &mut self.hts_final, capped);
            }
            SettingId::EnablePush => {
                ensure!(!check_enable_push_client || s.value == 0, H2Error::ProtocolError);
                self.enable_push = Some(s.value != 0);
            }
            SettingId::MaxConcurrentStreams => self.mcs = Some(s.value),
            SettingId::InitialWindowSize => self.iws = s.value,
            SettingId::MaxFrameSize => self.mfs = s.value,
            SettingId::MaxHeaderListSize => self.mhls = Some(s.value),
            SettingId::EnableConnectProtocol => update_connect_protocol(&mut self.ecp, s.value)?,
            SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut self.nrp, s.value)?,
            _ => {}
        }
        Ok(())
    }
}

#[inline]
pub(crate) fn collect_local_settings(config: &super::H2Config, out: &mut [Setting; MAX_LOCAL_SETTINGS_COUNT]) -> usize {
    let mut n = 0usize;
    let mut push = |id, value| {
        out[n] = Setting { id, value };
        n += 1;
    };
    push(SettingId::HeaderTableSize, config.header_table_size.min(u32::MAX as usize) as u32);
    if config.role == H2Role::Client {
        push(SettingId::EnablePush, u32::from(config.enable_push));
    }
    for (id, v) in [
        (SettingId::MaxConcurrentStreams, config.max_concurrent_streams),
        (SettingId::InitialWindowSize, config.initial_window_size),
        (SettingId::MaxFrameSize, config.max_frame_size),
        (SettingId::MaxHeaderListSize, config.max_header_list_size.min(u32::MAX as usize) as u32),
    ] {
        push(id, v);
    }
    for (cond, id) in [(config.enable_connect_protocol, SettingId::EnableConnectProtocol), (config.no_rfc7540_priorities, SettingId::NoRfc7540Priorities)] {
        if cond {
            push(id, 1);
        }
    }
    if config.wt_max_sessions > 0 {
        push(SettingId::WtMaxSessions, config.wt_max_sessions);
    }
    n
}

impl H2Connection {
    /// Encodes a `SETTINGS ACK` frame into `out`.
    pub fn send_settings_ack(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        encode_frame(&Frame::Settings { ack: true, payload: &[] }, out)
    }

    /// Encodes a `SETTINGS` frame into `out`, validating parameters and queuing changes to take effect on `SETTINGS ACK`.
    #[inline(always)]
    pub fn send_settings(&mut self, settings: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_settings_dyn(settings, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    pub(crate) fn send_settings_dyn(&mut self, settings: &[Setting], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        ensure!(settings.len().checked_mul(6).is_some_and(|l| l <= self.effective_max_send_frame_size() as usize), H2Error::FrameSizeError);
        ensure!(settings.len() <= self.config.max_settings_entries, H2Error::ControlFrameLimitExceeded);
        let (role, mut enable_connect, mut no_prio, mut pending) = (self.config.role, self.config.enable_connect_protocol, self.opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL), PendingLocalSettings::default());
        let written = encode_settings_parts_with_dyn(settings, &[], out, &mut |s| {
            s.validate()?;
            match s.id {
                SettingId::EnablePush => {
                    ensure!(role != H2Role::Server || s.value == 0, H2Error::ProtocolError);
                    if role == H2Role::Client {
                        pending.enable_push = Some(s.value != 0);
                    }
                }
                SettingId::EnableConnectProtocol => update_connect_protocol(&mut enable_connect, s.value)?,
                SettingId::NoRfc7540Priorities => update_immutable_bool_setting(&mut no_prio, s.value)?,
                SettingId::HeaderTableSize => track_min_final(&mut pending.header_table_size_min, &mut pending.header_table_size, s.value as usize),
                SettingId::MaxFrameSize => pending.max_frame_size = Some(s.value),
                SettingId::MaxConcurrentStreams => pending.max_concurrent_streams = Some(s.value),
                SettingId::MaxHeaderListSize => pending.max_header_list_size = Some(s.value as usize),
                SettingId::InitialWindowSize => pending.initial_window_size = Some(pending.initial_window_size.map_or((s.value, s.value, s.value), |(lo, hi, _)| (lo.min(s.value), hi.max(s.value), s.value))),
                _ => {}
            }
            Ok(())
        })?;
        (self.config.enable_connect_protocol, self.config.header_security.allow_extended_connect) = (enable_connect, enable_connect);
        self.set_opt_bool_flag(F_LOC_NO_PRIO_SET, F_LOC_NO_PRIO_VAL, no_prio);
        if let Some(v) = no_prio {
            self.config.no_rfc7540_priorities = v;
        }
        if let Some(sz) = pending.header_table_size
            && sz > self.hpack.protocol_max_table_size()
        {
            self.hpack.set_protocol_max_table_size(sz);
        }
        let (cur_mfs, cur_mcs, cur_mhls) = (self.active_max_frame_size(), self.active_max_concurrent_streams(), self.active_max_header_list_size());
        let c = self.cold_mut();
        if let Some(v) = pending.max_frame_size {
            c.active_max_frame_size = Some(cur_mfs.max(v));
        }
        if let Some(v) = pending.max_concurrent_streams {
            c.active_max_concurrent_streams = Some(cur_mcs.max(v));
        }
        if let Some(v) = pending.max_header_list_size {
            c.active_max_header_list_size = Some(cur_mhls.max(v.min(u32::MAX as usize) as u32));
        }
        self.push_pending_local_settings(pending);
        Ok(written)
    }

    /// Encodes this connection's local [`H2Config`](super::H2Config) parameters plus custom `SettingId::Unknown` extension settings in one atomic `SETTINGS` frame (plus connection `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`).
    #[inline(always)]
    pub fn send_local_settings_with_extensions(&mut self, extensions: &[Setting], out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_local_settings_with_extensions_dyn(extensions, &mut as_dyn_sink(out))
    }
    #[inline(never)]
    fn send_local_settings_with_extensions_dyn(&mut self, extensions: &[Setting], out: &mut dyn ByteSink) -> Result<usize, H2Error> {
        ensure!(self.pending_settings_acks() < MAX_PENDING_LOCAL_SETTINGS as u32, H2Error::ControlFrameLimitExceeded);
        for &s in extensions {
            ensure!(matches!(s.id, SettingId::Unknown(_)), H2Error::ProtocolError);
        }
        let max_entries = self.config.max_settings_entries;
        if self.has_flag(F_LOC_SETTINGS_SENT) {
            ensure!(extensions.len() <= max_entries, H2Error::ControlFrameLimitExceeded);
            ensure!(extensions.len().checked_mul(6).is_some_and(|l| l <= self.effective_max_send_frame_size() as usize), H2Error::FrameSizeError);
            let w = encode_settings_parts_with_dyn(extensions, &[], out, &mut |_| Ok(()))?;
            self.push_pending_local_settings(PendingLocalSettings::default());
            return Ok(w);
        }
        let mut local = [Setting { id: SettingId::HeaderTableSize, value: 0 }; MAX_LOCAL_SETTINGS_COUNT];
        let mut n = collect_local_settings(&self.config, &mut local);
        if self.config.wt_max_sessions > 0
            && let Some(loc) = self.cold.as_deref().and_then(|c| c.local_wt_settings)
        {
            for (id, val) in [
                (SettingId::WtInitialMaxData, loc.initial_max_data),
                (SettingId::WtInitialMaxStreamDataUni, loc.initial_max_stream_data_uni),
                (SettingId::WtInitialMaxStreamDataBidi, loc.initial_max_stream_data_bidi),
                (SettingId::WtInitialMaxStreamsUni, loc.initial_max_streams_uni),
                (SettingId::WtInitialMaxStreamsBidi, loc.initial_max_streams_bidi),
            ] {
                if let Some(v) = val {
                    local[n] = Setting { id, value: v };
                    n += 1;
                }
            }
        }
        let total = n.checked_add(extensions.len()).ok_or(H2Error::ControlFrameLimitExceeded)?;
        ensure!(total <= max_entries, H2Error::ControlFrameLimitExceeded);
        ensure!(total.checked_mul(6).is_some_and(|l| l <= self.effective_max_send_frame_size() as usize), H2Error::FrameSizeError);
        let written = write_atomic(out, |out| -> Result<(), H2Error> {
            encode_settings_parts_with_dyn(&local[..n], extensions, out, &mut |_| Ok(()))?;
            let d = self.config.initial_connection_window_size - DEFAULT_INITIAL_WINDOW_SIZE;
            if !self.has_flag(F_CONN_WIN_ANNOUNCED) && d > 0 {
                encode_frame(&Frame::WindowUpdate { stream_id: 0, increment: d }, out)?;
            }
            Ok(())
        })?;
        self.flags |= F_CONN_WIN_ANNOUNCED | F_LOC_SETTINGS_SENT;
        if self.config.no_rfc7540_priorities && !self.has_flag(F_LOC_NO_PRIO_SET) {
            self.flags |= F_LOC_NO_PRIO_SET | F_LOC_NO_PRIO_VAL;
        }
        if self.hpack.protocol_max_table_size() < DEFAULT_HEADER_TABLE_SIZE {
            self.hpack.raise_initial_max_table_size(DEFAULT_HEADER_TABLE_SIZE);
        }
        let old_iws = self.active_initial_window_size();
        let new_iws = old_iws.max(DEFAULT_INITIAL_WINDOW_SIZE);
        let (new_mcs, new_mhls) = (self.active_max_concurrent_streams().max(DEFAULT_PRE_ACK_MAX_CONCURRENT_STREAMS), self.active_max_header_list_size().max(65_536));
        {
            let c = self.cold_mut();
            c.active_initial_window_size = Some(new_iws);
            c.active_max_concurrent_streams = Some(new_mcs);
            c.active_max_header_list_size = Some(new_mhls);
        }
        if new_iws > old_iws && !self.streams.is_empty() {
            self.apply_recv_window_delta((new_iws - old_iws) as i64);
        }
        let iws = self.config.initial_window_size;
        self.push_pending_local_settings(PendingLocalSettings {
            header_table_size_min: Some(self.config.header_table_size),
            header_table_size: Some(self.config.header_table_size),
            max_frame_size: Some(self.config.max_frame_size),
            max_concurrent_streams: Some(self.config.max_concurrent_streams),
            max_header_list_size: Some(self.config.max_header_list_size),
            initial_window_size: Some((iws, iws, iws)),
            enable_push: (self.config.role == H2Role::Client).then_some(self.config.enable_push),
        });
        Ok(written)
    }

    /// Encodes this connection's local [`H2Config`](super::H2Config) parameters as `SETTINGS` (plus connection `WINDOW_UPDATE` if `initial_connection_window_size > 65_535`).
    #[inline]
    pub fn send_local_settings(&mut self, out: &mut (impl ByteSink + ?Sized)) -> Result<usize, H2Error> {
        self.send_local_settings_with_extensions(&[], out)
    }

    fn apply_recv_window_delta(&mut self, d: i64) {
        let _ = self.streams.try_for_each_mut(|e| {
            if e.state.has_active_recv_window() {
                e.recv_window = ((e.recv_window as i64) + d).min(MAX_WINDOW_SIZE as i64) as i32;
            }
            Ok(())
        });
        if let Some(c) = self.cold.as_deref_mut() {
            let streams = &self.streams;
            c.stream_recv_windows.for_each_mut(|sid, w| {
                if streams.get(sid as u32).is_some_and(|e| e.state.has_active_recv_window()) {
                    w.active = ((w.active as i64) + d).clamp(0, MAX_WINDOW_SIZE as i64) as u32;
                }
            });
        }
    }

    fn pending_maxima(&self) -> (usize, u32, u32, usize) {
        let Some(c) = self.cold.as_deref() else { return (0, 0, 0, 0) };
        c.pending_local_settings.iter().fold((0, 0, 0, 0), |(hts, mfs, mcs, mhls), p| {
            (hts.max(p.header_table_size.unwrap_or(0)), mfs.max(p.max_frame_size.unwrap_or(0)), mcs.max(p.max_concurrent_streams.unwrap_or(0)), mhls.max(p.max_header_list_size.unwrap_or(0)))
        })
    }

    pub(super) fn check_stream_windows(&self, d_lo: i64, d_hi: i64, recv: bool) -> Result<(), H2Error> {
        if let Some((lo, hi)) = self.streams.window_bounds(recv) {
            ensure!((hi as i64) + d_hi <= MAX_WINDOW_SIZE as i64 && (lo as i64) + d_lo >= i32::MIN as i64, H2Error::WindowOverflow);
        }
        Ok(())
    }

    #[inline]
    pub(super) fn commit_remote_settings(&mut self, st: RemoteSettingsState) {
        (self.remote_initial_window_size, self.remote_max_frame_size) = (st.iws, st.mfs);
        self.set_flag(F_HAS_REM_MAX_CONCURRENT, st.mcs.is_some());
        self.remote_max_concurrent_streams = st.mcs.unwrap_or(0);
        self.set_flag(F_HAS_REM_MAX_HDR_LIST, st.mhls.is_some());
        self.remote_max_header_list_size = st.mhls.unwrap_or(0);
        self.set_opt_bool_flag(F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL, st.nrp);
        self.set_flag(F_REM_EXT_CONNECT, st.ecp);
        if let Some(ep) = st.enable_push {
            self.set_flag(F_REM_PUSH_DISABLED, !ep);
        }
        if let (Some(min_c), Some(fin_c)) = (st.hts_min, st.hts_final) {
            self.apply_remote_hts(st.peer_hts, min_c, fin_c, st.hts_shrunk);
        }
    }

    #[cold]
    #[inline(never)]
    fn apply_remote_hts(&mut self, peer_hts: usize, min_c: usize, fin_c: usize, hts_shrunk: bool) {
        self.cold_mut().peer_header_table_size = Some(peer_hts.min(u32::MAX as usize) as u32);
        let (cur_hts, min_u32, fin_u32) = (self.remote_header_table_size as usize, min_c.min(u32::MAX as usize) as u32, fin_c.min(u32::MAX as usize) as u32);
        if let Some(ob) = self.outbound.as_mut() {
            if hts_shrunk || min_c < cur_hts {
                ob.hpack.queue_size_update(min_c);
                if fin_c != min_c {
                    ob.hpack.queue_size_update(fin_c);
                }
            } else if fin_c != cur_hts {
                ob.hpack.set_max_table_size(fin_c);
            }
        } else if hts_shrunk || min_c != cur_hts || fin_c != cur_hts || self.cold.as_deref().is_some_and(|c| c.outbound_pending_min.is_some()) {
            let c = self.cold_mut();
            (c.outbound_pending_min, c.outbound_pending_final) = (Some(c.outbound_pending_min.map_or(min_u32, |m| m.min(min_u32))), Some(fin_u32));
        }
        self.remote_header_table_size = fin_u32;
    }

    pub(super) fn apply_acked_local_settings(&mut self) -> Result<(), H2Error> {
        let acked = self.cold.as_deref().and_then(|c| c.pending_local_settings.front().copied()).ok_or(H2Error::ProtocolError)?;
        let cur_iws = self.active_initial_window_size();
        if let Some((lo, hi, _)) = acked.initial_window_size
            && !self.streams.is_empty()
            && (lo != cur_iws || hi != cur_iws)
        {
            self.check_stream_windows((lo as i64) - (cur_iws as i64), (hi as i64) - (cur_iws as i64), true)?;
        }
        if let Some(c) = self.cold.as_deref_mut() {
            c.pending_local_settings.pop_front();
            if let Some(t) = c.timers.as_deref_mut() {
                t.settings_deadline_us = t.last_now_us.filter(|_| !c.pending_local_settings.is_empty() && self.config.settings_ack_timeout_us > 0).map(|now| now.saturating_add(self.config.settings_ack_timeout_us));
            }
        }
        if self.config.role == H2Role::Client
            && let Some(ep) = acked.enable_push
        {
            self.set_flag(F_LOC_PUSH_DISABLED, !ep);
            self.config.enable_push = ep;
        }
        if let Some(min_sz) = acked.header_table_size_min {
            self.hpack.set_protocol_max_table_size(min_sz);
        }
        let (max_hts, max_mfs, max_mcs, max_mhls) =
            if acked.header_table_size.is_some() || acked.max_frame_size.is_some() || acked.max_concurrent_streams.is_some() || acked.max_header_list_size.is_some() { self.pending_maxima() } else { (0, 0, 0, 0) };
        if let Some(sz) = acked.header_table_size {
            self.config.header_table_size = sz;
            self.hpack.set_protocol_max_table_size(sz.max(max_hts));
        }
        if let Some(v) = acked.max_frame_size {
            self.config.max_frame_size = v;
            self.cold_mut().active_max_frame_size = Some(v.max(max_mfs));
        }
        if let Some(v) = acked.max_concurrent_streams {
            self.config.max_concurrent_streams = v;
            self.cold_mut().active_max_concurrent_streams = Some(v.max(max_mcs));
            self.streams.set_retain_cap(self.config.max_concurrent_streams);
        }
        if let Some(v) = acked.max_header_list_size {
            self.config.max_header_list_size = v;
            self.cold_mut().active_max_header_list_size = Some(v.max(max_mhls).min(u32::MAX as usize) as u32);
        }
        if let Some((_, _, iws)) = acked.initial_window_size {
            let d = (iws as i64) - (self.active_initial_window_size() as i64);
            self.config.initial_window_size = iws;
            self.cold_mut().active_initial_window_size = Some(iws);
            if d != 0 {
                self.apply_recv_window_delta(d);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    pub(super) fn apply_remote_settings(&mut self, payload: &[u8]) -> Result<(), H2Error> {
        ensure!(payload.len() / 6 <= self.config.max_settings_entries, H2Error::ControlFrameLimitExceeded);
        let (orig_iws, mut seen_iws, mut min_delta, mut max_delta, mut final_delta) = (self.remote_initial_window_size as i64, false, 0i64, 0i64, 0i64);
        let (eff_enc_hts, is_client) = (self.effective_encoder_header_table_size(), self.config.role == H2Role::Client);
        let mut st = RemoteSettingsState {
            mcs: self.remote_max_concurrent_streams(),
            iws: self.remote_initial_window_size,
            mfs: self.remote_max_frame_size,
            mhls: self.has_flag(F_HAS_REM_MAX_HDR_LIST).then_some(self.remote_max_header_list_size),
            ecp: self.has_flag(F_REM_EXT_CONNECT),
            nrp: self.opt_bool_flag(F_REM_NO_PRIO_SET, F_REM_NO_PRIO_VAL),
            peer_hts: self.cold.as_deref().and_then(|c| c.peer_header_table_size).map_or(DEFAULT_HEADER_TABLE_SIZE, |v| v as usize),
            ..RemoteSettingsState::default_initial()
        };
        let mut ext = SmallBuf::<(u16, u32), DEFAULT_MAX_SETTINGS_ENTRIES>::new((0, 0));
        let mut wt_buf = SmallBuf::<(SettingId, u32), 8>::new((SettingId::WtMaxSessions, 0));
        for c in payload.as_chunks::<6>().0 {
            let s = Setting::from_bytes(c);
            if let Err(e) = s.validate() {
                self.last_consumed_frame_len = 0;
                return Err(e);
            }
            if let SettingId::Unknown(id) = s.id {
                ext.push((id, s.value));
                continue;
            }
            if matches!(
                s.id,
                SettingId::WtMaxSessions
                    | SettingId::WtInitialMaxData
                    | SettingId::WtInitialMaxStreamDataUni
                    | SettingId::WtInitialMaxStreamDataBidi
                    | SettingId::WtInitialMaxStreamsUni
                    | SettingId::WtInitialMaxStreamsBidi
            ) {
                wt_buf.push((s.id, s.value));
                continue;
            }
            st.apply_setting(s, eff_enc_hts, is_client)?;
            if s.id == SettingId::InitialWindowSize {
                let d = (s.value as i64) - orig_iws;
                (seen_iws, min_delta, max_delta, final_delta) = if seen_iws { (true, min_delta.min(d), max_delta.max(d), d) } else { (true, d, d, d) };
            }
        }
        if seen_iws && (min_delta != 0 || max_delta != 0) && !self.streams.is_empty() {
            self.check_stream_windows(min_delta, max_delta, false)?;
        }
        self.commit_remote_settings(st);
        if !ext.is_empty() {
            let c = self.cold_mut();
            ext.for_each(|(id, val)| c.record_remote_ext_setting(id, val));
        }
        if !wt_buf.is_empty() {
            let c = self.cold_mut();
            wt_buf.for_each(|(id, val)| c.record_remote_wt_setting(id, val));
        }
        if seen_iws && final_delta != 0 && !self.streams.is_empty() {
            let (cap, seed) = (self.streams.len().saturating_mul(2).max(256), self.stream_hash_seed());
            let (queues, streams, cold) = (&mut self.queues, &mut self.streams, &mut self.cold);
            queues.apply_send_window_delta(streams, final_delta, |sid| {
                crate::get_or_alloc_boxed(cold, || super::ColdQueues::new_with_seed(seed)).record_window_unblocked(sid, cap);
            });
        }
        Ok(())
    }
}
