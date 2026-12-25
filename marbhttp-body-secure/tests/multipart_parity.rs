use marbhttp_body_secure::multipart::{byteranges_wire_len, MultipartConfig, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder, MAX_BOUNDARY_LEN};
use marbhttp_header_secure::SliceSink;

const CONST_WIRE_LEN: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 100, &[(0, 9), (20, 29)]);
const CONST_EMPTY_RANGES_LEN: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 100, &[]);
const CONST_INVALID_BOUNDARY: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bad ", b"text/plain", 100, &[(0, 5)]);
const CONST_INVALID_RANGE: Option<u64> = SecureMultipartEncoder::byteranges_wire_len(b"bnd123", b"text/plain", 10, &[(5, 10)]);
const _: usize = MAX_BOUNDARY_LEN;
const _: fn(&SecureMultipartDecoder) -> &[u8] = SecureMultipartDecoder::boundary;
const _: fn(&SecureMultipartEncoder) -> &[u8] = SecureMultipartEncoder::boundary;

#[test]
fn secure_multipart_decoder_exposes_boundary_and_config() {
    let inner = MultipartConfig::new().with_max_parts(12).with_max_part_body(4096).with_strict_crlf(false);
    let cfg = SecureMultipartConfig::new().with_limits(inner);
    let dec = SecureMultipartDecoder::new(b"my-boundary-42", cfg).unwrap();

    assert_eq!(dec.boundary(), b"my-boundary-42");
    let exposed: MultipartConfig = dec.config();
    assert_eq!(exposed.max_parts, 12);
    assert_eq!(exposed.max_part_body, 4096);
    assert!(exposed.strict_crlf, "SecureMultipartDecoder must enforce strict_crlf = true");
    assert_eq!(dec.secure_config().inner, exposed);
    assert!(!dec.last_header_has_underscore());
}

#[test]
fn secure_multipart_encoder_const_byteranges_wire_len_matches_encoder_and_wire_output() {
    assert_eq!(CONST_WIRE_LEN, byteranges_wire_len(b"bnd123", b"text/plain", 100, &[(0, 9), (20, 29)]));
    assert_eq!(CONST_EMPTY_RANGES_LEN, byteranges_wire_len(b"bnd123", b"text/plain", 100, &[]));
    assert_eq!(CONST_INVALID_BOUNDARY, None);
    assert_eq!(CONST_INVALID_RANGE, None);

    // Verify exact byte count against actual SecureMultipartEncoder wire output.
    let mut enc = SecureMultipartEncoder::new(b"bnd123", SecureMultipartConfig::new()).unwrap();
    let mut buf = [0u8; 512];
    let mut sink = SliceSink::new(&mut buf);
    enc.start_byterange_part(b"text/plain", 0, 9, 100, &mut sink).unwrap();
    enc.write_body(b"0123456789", &mut sink).unwrap();
    enc.start_byterange_part(b"text/plain", 20, 29, 100, &mut sink).unwrap();
    enc.write_body(b"abcdefghij", &mut sink).unwrap();
    enc.finish(&mut sink).unwrap();
    assert_eq!(CONST_WIRE_LEN, Some(sink.as_slice().len() as u64));
    assert_eq!(CONST_WIRE_LEN, Some(enc.wire_written()));

    // Edge cases: invalid content-type (empty, CTL, DEL), invalid boundary (empty, >70 bytes), reversed range, overflow.
    for (b, ct, total, ranges) in [
        (b"".as_slice(), b"text/plain".as_slice(), 10u64, &[(0, 1)][..]),
        (&[b'a'; 71][..], b"text/plain", 10, &[(0, 1)][..]),
        (b"ok", b"", 10, &[(0, 1)][..]),
        (b"ok", b"text/plain\r\n", 10, &[(0, 1)][..]),
        (b"ok", b"text/\x7fplain", 10, &[(0, 1)][..]),
        (b"ok", b"text/plain", 10, &[(5, 4)][..]),
        (b"ok", b"text/plain", u64::MAX, &[(0, u64::MAX - 1), (0, u64::MAX - 1)][..]),
    ] {
        assert_eq!(SecureMultipartEncoder::byteranges_wire_len(b, ct, total, ranges), None);
        assert_eq!(byteranges_wire_len(b, ct, total, ranges), None);
    }

    // Valid HTAB in content-type is accepted by both.
    assert_eq!(SecureMultipartEncoder::byteranges_wire_len(b"ok", b"text/plain;\tcharset=utf-8", 50, &[(0, 0)]), byteranges_wire_len(b"ok", b"text/plain;\tcharset=utf-8", 50, &[(0, 0)]),);
}
