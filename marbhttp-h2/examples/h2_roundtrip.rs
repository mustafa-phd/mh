use marbhttp_h2::{ErrorScope, H2Config, H2Connection, H2Error, H2Event};

fn main() {
    let mut server = H2Connection::new(H2Config::new().with_enable_connect_protocol(true));
    let mut client = H2Connection::new_client(H2Config::new());

    // 1. Exchange server SETTINGS advertising RFC 8441 Extended CONNECT.
    let (mut s2c, mut c2s) = (Vec::new(), Vec::new());
    server.send_local_settings(&mut s2c).expect("server settings");
    let (H2Event::Settings { ack: false }, _) = client.feed_frame(&s2c).expect("client read settings") else {
        panic!("expected SETTINGS");
    };

    // 2. Client writes preface, sends POST request, RFC 9218 PRIORITY_UPDATE, and DATA.
    client.write_client_preface(&mut c2s).expect("client preface");
    let sid = client.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/echo"), (b"content-length", b"5")], false, &mut c2s).expect("send request");
    client.send_priority_update(sid, b"u=1, i", &mut c2s).expect("send priority update");
    client.send_data(sid, b"hello", true, &mut c2s).expect("send data");

    // 3. Server reads preface + request HEADERS + PRIORITY_UPDATE + DATA.
    let mut pos = server.feed_preface(&c2s).expect("server preface");
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, n) = server.feed_frame(&c2s[pos..]).expect("req headers") else {
        panic!("expected RequestHeaders");
    };
    assert_eq!((stream_id, end_stream, head.content_length), (sid, false, Some(5)));
    pos += n;

    let (H2Event::PriorityUpdate { prioritized_element_id, .. }, n) = server.feed_frame(&c2s[pos..]).expect("priority update") else {
        panic!("expected PriorityUpdate");
    };
    assert_eq!(prioritized_element_id, sid);
    pos += n;

    let (H2Event::Data { data, end_stream, .. }, _) = server.feed_frame(&c2s[pos..]).expect("req data") else {
        panic!("expected Data");
    };
    assert_eq!((data, end_stream), (b"hello".as_slice(), true));

    // 4. Server sends 103 Early Hints + 200 OK + DATA, then two-phase graceful GOAWAY.
    s2c.clear();
    server.send_informational_response(sid, &[(b":status", b"103"), (b"link", b"</app.js>; rel=preload")], &mut s2c).expect("send 103");
    server.send_response(sid, &[(b":status", b"200")], false, &mut s2c).expect("send 200");
    server.send_data(sid, b"world", true, &mut s2c).expect("send resp data");
    server.begin_graceful_shutdown(*b"drain123", &mut s2c).expect("begin graceful goaway");
    server.finish_graceful_shutdown(&mut s2c).expect("finish graceful goaway");
    assert!(server.is_drained());

    let (H2Event::InformationalResponse { head: info, .. }, n1) = client.feed_frame(&s2c).expect("read 103") else {
        panic!("expected 103");
    };
    let (H2Event::Response { head: resp, .. }, n2) = client.feed_frame(&s2c[n1..]).expect("read 200") else {
        panic!("expected 200");
    };
    let (H2Event::Data { data: resp_body, end_stream: resp_end, .. }, _) = client.feed_frame(&s2c[n1 + n2..]).expect("read resp data") else {
        panic!("expected resp data");
    };
    assert_eq!((info.status, resp.status, resp_body, resp_end), (103, 200, b"world".as_slice(), true));

    // 5. Inspect RFC 9113 §5.4 error scoping.
    assert_eq!(H2Error::StreamClosed.scope(), ErrorScope::Stream);
    assert_eq!(H2Error::ProtocolError.scope(), ErrorScope::Connection);

    println!("h2 roundtrip ok: stream={sid}, statuses=[{}, {}], body={:?}, drained={}", info.status, resp.status, String::from_utf8_lossy(resp_body), server.is_drained());
}
