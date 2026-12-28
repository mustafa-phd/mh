use marbhttp_body::{ChunkedEncoder, FormEncoder, Framing, NdjsonEncoder, NdjsonFormat, SseEncoder};
use marbhttp_body_secure::{multipart::SecureMultipartConfig, SecureBodyEncoder, SecureMultipartEncoder};
use marbhttp_h2::{encode_capsule as encode_h2_capsule, encode_frame, encode_settings, Capsule as H2Capsule, Frame, Setting, SettingId};
use marbhttp_h3::{encode_capsule as encode_h3_capsule, encode_h3_datagram, encode_h3_frame, encode_h3_settings, Capsule as H3Capsule, H3Frame, H3Setting, H3SettingId};
use marbhttp_header::{encode_allow, media::encode_content_encoding, media::ContentCoding, Method};
use marbhttp_header_secure::{cookie::SetCookie, encode_http1_request_head, encode_http1_response_head, uri::normalize_path, ByteSink, SecureConfig, SinkOverflow};

/// Custom wrapper `ByteSink` used as a distinct third sink type for monomorphization checks.
#[derive(Debug, Default)]
pub struct WrapperSink {
    buf: Vec<u8>,
    writes: usize,
}

impl WrapperSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn writes(&self) -> usize {
        self.writes
    }
}

impl ByteSink for WrapperSink {
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.writes += 1;
        self.buf.push(byte);
        Ok(())
    }

    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.writes += 1;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    fn reserve(&mut self, additional: usize) {
        self.buf.reserve(additional);
    }
}

/// Exercises representative public `ByteSink` encoders across all 6 library crates.
pub fn exercise_bytesink_encoders<S: ByteSink + ?Sized>(sink: &mut S) -> usize {
    let cfg = SecureConfig::new();
    let mut written = 0usize;

    written += encode_http1_request_head(b"POST", b"/v1/items", &[(b"Host", b"api.example.com"), (b"Content-Length", b"5")], &cfg, sink).expect("h1 req");
    written += encode_http1_response_head(200, &[(b"Content-Type", b"application/json"), (b"Content-Length", b"2")], &cfg, sink).expect("h1 resp");
    let norm = normalize_path(b"/a/b/../c/./d", sink).expect("normalize_path");
    written += norm.written_len().expect("normalized path written");
    written += SetCookie::parse(b"sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax").expect("cookie").encode(sink).expect("cookie enc");

    written += encode_allow(&[Method::Get, Method::Post, Method::Head], sink).expect("allow");
    written += encode_content_encoding(&[ContentCoding::Zstd, ContentCoding::Gzip], sink).expect("ce");

    let mut chunked = ChunkedEncoder::new();
    written += chunked.write_chunk(b"hello", sink).expect("chunk");
    written += chunked.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], sink).expect("trailers");

    let mut form = FormEncoder::new();
    written += form.field(b"q", b"hello world", sink).expect("form");

    let mut sse = SseEncoder::new();
    written += sse.data(b"ping", sink).expect("sse data");
    written += sse.end_event(sink).expect("sse end");

    let mut ndjson = NdjsonEncoder::new(NdjsonFormat::Ndjson);
    written += ndjson.write_record(b"{\"ok\":true}", sink).expect("ndjson");

    let mut sec_body = SecureBodyEncoder::new(Framing::Chunked);
    written += sec_body.write(b"payload", sink).expect("sec body");
    written += sec_body.finish_with_trailers([(b"X-Sig".as_slice(), b"ok".as_slice())], sink).expect("sec trailers");

    let mut mp = SecureMultipartEncoder::new(b"bnd42", SecureMultipartConfig::new()).expect("mp");
    written += mp.start_form_part(b"field", Some(b"a.txt"), Some(b"text/plain"), [], sink).expect("mp start");
    written += mp.write_body(b"abc", sink).expect("mp body");
    written += mp.finish(sink).expect("mp end");

    written += encode_settings(&[Setting { id: SettingId::MaxConcurrentStreams, value: 128 }], sink).expect("h2 settings");
    written += encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: b"h2", pad_len: 0 }, sink).expect("h2 frame");
    written += encode_h2_capsule(&H2Capsule::Datagram { payload: b"cap" }, sink).expect("h2 capsule");

    written += encode_h3_settings(&[H3Setting { id: H3SettingId::MaxFieldSectionSize, value: 65_536 }], sink).expect("h3 settings");
    written += encode_h3_frame(&H3Frame::Data { payload: b"h3" }, sink).expect("h3 frame");
    written += encode_h3_capsule(&H3Capsule::Datagram { payload: b"cap3" }, sink).expect("h3 capsule");
    written += encode_h3_datagram(0, b"dg", sink).expect("h3 dgram");

    written
}

/// Runs the encoder suite on a single sink type (`Vec<u8>`).
#[cfg(test)]
fn run_single_sink() -> usize {
    let mut vec_sink = Vec::with_capacity(1024);
    let n = exercise_bytesink_encoders(&mut vec_sink);
    n + vec_sink.len()
}

/// Runs the encoder suite across 3 distinct sink types (`Vec<u8>`, `SliceSink`, `WrapperSink`)
/// and asserts byte-for-byte parity across all three.
#[cfg(test)]
fn run_three_sinks() -> usize {
    let mut vec_sink = Vec::with_capacity(1024);
    let n1 = exercise_bytesink_encoders(&mut vec_sink);

    let mut raw = [0u8; 2048];
    let mut slice_sink = marbhttp_header_secure::SliceSink::new(&mut raw);
    let n2 = exercise_bytesink_encoders(&mut slice_sink);

    let mut wrap_sink = WrapperSink::new();
    let n3 = exercise_bytesink_encoders(&mut wrap_sink);

    assert_eq!(n1, n2);
    assert_eq!(n1, n3);
    assert_eq!(vec_sink.as_slice(), slice_sink.as_slice());
    assert_eq!(vec_sink.as_slice(), wrap_sink.as_slice());
    assert!(wrap_sink.writes() > 0);
    n1 + n2 + n3 + vec_sink.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytesink_encoders_match_across_three_sink_types() {
        assert!(run_single_sink() > 0);
        assert!(run_three_sinks() > 0);
    }
}
