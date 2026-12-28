use marbhttp_h2::{H2Config, H2Connection};

pub fn ext_connect_pair(srv_cfg: H2Config) -> (H2Connection, H2Connection) {
    let mut srv = H2Connection::new(srv_cfg.with_require_preface(false).with_enable_connect_protocol(true));
    let mut cli = H2Connection::new_client(H2Config::new().with_require_preface(false));
    let mut wire = Vec::new();
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    (srv, cli)
}

pub fn open_ext_connect(cli: &mut H2Connection, srv: &mut H2Connection, path: &[u8]) -> u32 {
    let mut wire = Vec::new();
    let sid = cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", path)], false, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    wire.clear();
    srv.send_response(sid, &[(b":status", b"200")], false, &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    sid
}
