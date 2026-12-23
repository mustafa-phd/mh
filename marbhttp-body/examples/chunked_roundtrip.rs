use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, ChunkedEncoder, Framing, SliceSink, Step, Trailer, TrailerIter};

fn main() {
    // 1. Encode a chunked body + trailer into a fixed stack buffer via SliceSink.
    let mut wire = [0u8; 128];
    let mut sink = SliceSink::new(&mut wire);
    let mut enc = ChunkedEncoder::new();
    enc.write_chunk(b"hello ", &mut sink).expect("chunk 1");
    enc.write_chunk(b"marbhttp", &mut sink).expect("chunk 2");
    enc.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256:demo".as_slice())], &mut sink).expect("finish with trailers");
    let encoded = sink.as_slice();

    // 2. Decode the chunked stream back with BodyDecoder + TrailerIter.
    let cfg = BodyConfig::new().with_max_body(1024);
    let mut dec = BodyDecoder::new(Framing::Chunked, cfg).expect("chunked decoder");
    let mut pos = 0usize;
    let mut body = Vec::new();
    let mut trailers = Vec::new();
    loop {
        match dec.step(&encoded[pos..]).expect("decode step") {
            Step::Data { data, consumed } => {
                body.extend_from_slice(data);
                pos += consumed;
            }
            Step::End { trailers: raw_trailers, consumed } => {
                pos += consumed;
                for item in TrailerIter::new(raw_trailers, cfg) {
                    let Trailer { name, value } = item.expect("valid trailer");
                    trailers.push((String::from_utf8_lossy(name).into_owned(), String::from_utf8_lossy(value).into_owned()));
                }
                break;
            }
            Step::Incomplete { .. } => panic!("unexpected incomplete chunked body"),
        }
    }
    assert_eq!(pos, encoded.len());
    assert_eq!(body, b"hello marbhttp");
    assert_eq!(trailers, vec![("X-Digest".to_string(), "sha256:demo".to_string())]);

    // 3. Also exercise the unified BodyEncoder for Content-Length framing.
    let mut cl_buf = [0u8; 32];
    let mut cl_sink = SliceSink::new(&mut cl_buf);
    let mut cl_enc = BodyEncoder::new(Framing::ContentLength(4));
    cl_enc.write(b"ping", &mut cl_sink).expect("write cl");
    cl_enc.finish(&mut cl_sink).expect("finish cl");
    assert_eq!(cl_sink.as_slice(), b"ping");

    println!("chunked roundtrip ok: body={:?}, trailers={trailers:?}, wire_bytes={}", String::from_utf8_lossy(&body), encoded.len());
}
