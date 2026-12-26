use super::common::{enc_headers, hdr_f};
use marbhttp_h2::{H2Connection, H2Event};

pub fn open_stream(conn: &mut H2Connection, stream_id: u32, method: &[u8], path: &[u8], end_stream: bool) {
    let wire = hdr_f(stream_id, end_stream, true, &enc_headers(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", path)], 0));
    let (ev, consumed) = conn.feed_frame(&wire).unwrap();
    assert_eq!(consumed, wire.len());
    assert!(matches!(ev, H2Event::RequestHeaders { stream_id: s, .. } if s == stream_id));
}
