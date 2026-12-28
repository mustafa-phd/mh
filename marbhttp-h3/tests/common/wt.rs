use crate::common::{bidi_stream, cli_cfg, drv_tr, feed_bidi_ok, feed_uni_ok, srv_cfg, uni_bytes, MockTransport};
use marbhttp_h3::{H3Config, H3TransportDriver};

pub fn wt_cfg(max_sessions: u64) -> H3Config {
    H3Config::new().with_enable_connect_protocol(true).with_enable_h3_datagram(true).with_enable_webtransport(true).with_webtransport_max_sessions(max_sessions)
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
