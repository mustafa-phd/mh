use marbhttp_body_secure::{decode_secure_chunked_with_trailers, SecureBodyConfig};

fn main() {
    let cfg = SecureBodyConfig::new();
    let valid_wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Digest: sha256=ok\r\n\r\n";
    let mut body = Vec::new();
    let dec = decode_secure_chunked_with_trailers(valid_wire, &cfg, |chunk| body.extend_from_slice(chunk)).expect("valid secure chunked body");
    assert_eq!(body, b"hello world");
    assert_eq!(dec.consumed, valid_wire.len());

    // Framing header smuggled in trailers is deterministically rejected.
    let smuggled_trailer = b"0\r\nContent-Length: 5\r\n\r\n";
    let err = decode_secure_chunked_with_trailers(smuggled_trailer, &cfg, |_| {}).expect_err("forbidden trailer must be rejected");

    println!("decoded secure chunked body: {:?} (trailers={:?}, rejected_trailer={err:?})", core::str::from_utf8(&body).expect("utf8"), core::str::from_utf8(dec.trailers).expect("utf8"),);
}
