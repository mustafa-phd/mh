use marbhttp_h2::H2Connection;

pub fn open_ext_connect(cli: &mut H2Connection, srv: &mut H2Connection, path: &[u8]) -> u32 {
    let mut wire = Vec::new();
    let sid = cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", b"cap.test"), (b":path", path)], false, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    wire.clear();
    srv.send_response(sid, &[(b":status", b"200")], false, &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    sid
}
