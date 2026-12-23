use marbhttp_h3::{encode_h3_frame, H3Config, H3Connection, H3ErrorCode, H3Event, H3Frame, H3TransportDriver, QuicTransport, SliceSink, TransportEvent};

#[derive(Default)]
struct MemTransport {
    uni: Vec<(u64, Vec<u8>)>,
    bidi: Vec<(u64, Vec<u8>, bool)>,
}

impl QuicTransport for MemTransport {
    type Error = ();

    fn send_uni_stream(&mut self, stream_id: u64, data: &[u8]) -> Result<usize, Self::Error> {
        self.uni.push((stream_id, data.to_vec()));
        Ok(data.len())
    }

    fn send_bidi_stream(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Self::Error> {
        self.bidi.push((stream_id, data.to_vec(), fin));
        Ok(data.len())
    }

    fn close_connection(&mut self, _code: H3ErrorCode, _reason: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn main() {
    let mut server = H3TransportDriver::new(H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true)));
    let mut client = H3TransportDriver::new(H3Connection::new_client_established(H3Config::new().with_enable_connect_protocol(true)));
    let (mut s_tr, mut c_tr) = (MemTransport::default(), MemTransport::default());

    // 1. Exchange Control stream SETTINGS and send an RFC 9218 PRIORITY_UPDATE.
    server.open_local_control_stream(&mut s_tr, 3).expect("server control stream");
    client.open_local_control_stream(&mut c_tr, 2).expect("client control stream");
    client.send_priority_update(&mut c_tr, false, 0, b"u=2, i").expect("client priority update");

    for (id, bytes) in s_tr.uni.drain(..) {
        client.process_event(&mut c_tr, TransportEvent::UniStreamData { stream_id: id, data: &bytes, fin: false }, |_, _| {}).expect("client ctrl");
    }
    for (id, bytes) in c_tr.uni.drain(..) {
        server.process_event(&mut s_tr, TransportEvent::UniStreamData { stream_id: id, data: &bytes, fin: false }, |_, _| {}).expect("server ctrl");
    }
    assert!(client.connection().peer_settings().enable_connect_protocol);
    assert_eq!(server.connection().stream_priority(0).urgency, 2);

    // 2. Client sends POST request + body; server replies with 103 + 200 + body.
    client
        .send_request(&mut c_tr, 0, &[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/items"), (b"content-length", b"5")], Some(b"hello"), true)
        .expect("send request");

    let mut req_body = Vec::new();
    for (id, bytes, fin) in c_tr.bidi.drain(..) {
        server
            .process_event(&mut s_tr, TransportEvent::BidiStreamData { stream_id: id, data: &bytes, fin }, |ev, _| {
                if let H3Event::Data { data, .. } = ev {
                    req_body.extend_from_slice(data);
                }
            })
            .expect("server recv req");
    }
    assert_eq!(req_body, b"hello");

    server.send_headers(&mut s_tr, 0, &[(b":status", b"103"), (b"link", b"</app.js>; rel=preload")], false).expect("send 103");
    server.send_response(&mut s_tr, 0, &[(b":status", b"200")], Some(b"world"), true).expect("send 200");

    let mut statuses = Vec::new();
    let mut resp_body = Vec::new();
    for (id, bytes, fin) in s_tr.bidi.drain(..) {
        client
            .process_event(&mut c_tr, TransportEvent::BidiStreamData { stream_id: id, data: &bytes, fin }, |ev, _| match ev {
                H3Event::InformationalResponse { head, .. } | H3Event::Response { head, .. } => statuses.push(head.status),
                H3Event::Data { data, .. } => resp_body.extend_from_slice(data),
                _ => {}
            })
            .expect("client recv resp");
    }
    assert_eq!(statuses, [103, 200]);
    assert_eq!(resp_body, b"world");

    // 3. Demonstrate allocation-free frame encoding with SliceSink.
    let mut frame_buf = [0u8; 32];
    let mut sink = SliceSink::new(&mut frame_buf);
    encode_h3_frame(&H3Frame::Data { payload: b"ok" }, &mut sink).expect("encode DATA frame");
    assert_eq!(sink.as_slice(), &[0x00, 0x02, b'o', b'k']);

    println!("h3 roundtrip ok: statuses={statuses:?}, req_body={:?}, resp_body={:?}", String::from_utf8_lossy(&req_body), String::from_utf8_lossy(&resp_body));
}
