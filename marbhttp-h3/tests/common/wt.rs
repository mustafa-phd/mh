use crate::common::{bidi_stream, cli_cfg, drv_tr, feed_bidi_ok, feed_uni_ok, mk_settings, setting, srv_cfg, uni_bytes, MockTransport};
use marbhttp_h3::{H3Config, H3SettingId, H3TransportDriver};

pub fn wt_cfg(max_sessions: u64) -> H3Config {
    H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(max_sessions)
}

pub fn wt_settings(max_sessions: u64) -> Vec<u8> {
    mk_settings(&[setting(H3SettingId::EnableConnectProtocol, 1), setting(H3SettingId::H3Datagram, 1), setting(H3SettingId::EnableWebTransport, 1), setting(H3SettingId::WebTransportMaxSessions, max_sessions)])
}

pub fn wt_req_hdrs<'a>(authority: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", authority), (b":path", path)]
}

pub fn setup_driver_pair(cli_h3_cfg: H3Config, srv_h3_cfg: H3Config) -> (H3TransportDriver, MockTransport, H3TransportDriver, MockTransport) {
    let ((mut cdrv, mut ctr), (mut sdrv, mut str_tr)) = (drv_tr(cli_cfg(cli_h3_cfg)), drv_tr(srv_cfg(srv_h3_cfg)));
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap();
    sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    feed_uni_ok(&mut sdrv, &mut str_tr, 2, &uni_bytes(&ctr.uni, 2), false).unwrap();
    feed_uni_ok(&mut cdrv, &mut ctr, 3, &uni_bytes(&str_tr.uni, 3), false).unwrap();
    (cdrv, ctr, sdrv, str_tr)
}

pub fn open_wt_session(cdrv: &mut H3TransportDriver, ctr: &mut MockTransport, sdrv: &mut H3TransportDriver, str_tr: &mut MockTransport, sid: u64, authority: &[u8], path: &[u8]) {
    cdrv.send_request(ctr, sid, &wt_req_hdrs(authority, path), None, false).unwrap();
    feed_bidi_ok(sdrv, str_tr, sid, &bidi_stream(&ctr.bidi, sid).0, false).unwrap();
    sdrv.send_response(str_tr, sid, &[(b":status", b"200")], None, false).unwrap();
    feed_bidi_ok(cdrv, ctr, sid, &bidi_stream(&str_tr.bidi, sid).0, false).unwrap();
}

pub struct DriverPair {
    pub c: H3TransportDriver,
    pub ct: MockTransport,
    pub s: H3TransportDriver,
    pub st: MockTransport,
}
impl DriverPair {
    pub fn new(cfg: H3Config) -> Self {
        let (c, ct, s, st) = setup_driver_pair(cfg, cfg);
        Self { c, ct, s, st }
    }
    pub fn wt(max_sessions: u64) -> Self {
        let mut p = Self::new(wt_cfg(max_sessions));
        p.open_wt(0, b"wt.example.com", b"/wt");
        assert!(p.s.connection().is_webtransport_session(0) && p.c.connection().is_webtransport_session(0));
        p.clear_io();
        p
    }
    pub fn open_wt(&mut self, sid: u64, host: &[u8], path: &[u8]) {
        open_wt_session(&mut self.c, &mut self.ct, &mut self.s, &mut self.st, sid, host, path);
    }
    pub fn clear_io(&mut self) {
        self.ct.bidi.clear();
        self.ct.uni.clear();
        self.st.bidi.clear();
        self.st.uni.clear();
    }
    pub fn c2s_bidi(&mut self, sid: u64, fin: bool) {
        let w = bidi_stream(&self.ct.bidi, sid).0;
        feed_bidi_ok(&mut self.s, &mut self.st, sid, &w, fin).unwrap();
    }
    pub fn s2c_bidi(&mut self, sid: u64, fin: bool) {
        let w = bidi_stream(&self.st.bidi, sid).0;
        feed_bidi_ok(&mut self.c, &mut self.ct, sid, &w, fin).unwrap();
    }
}
