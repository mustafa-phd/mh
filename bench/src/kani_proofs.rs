//! Bounded Kani formal verification harnesses for `marbhttp` codecs.
//!
//! Kept strictly inside `bench/` so all `marbhttp-*/src/` library crates remain
//! 100% free of test/verification code.

#[kani::proof]
fn kani_quic_varint_decode_bounds_and_roundtrip() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Ok((val, consumed)) = marbhttp_h3::decode_varint(&buf[..len]) {
        assert!(consumed == 1 || consumed == 2 || consumed == 4 || consumed == 8);
        assert!(consumed <= len);
        assert!(val <= marbhttp_h3::MAX_VARINT);

        let mut encoded = [0u8; 8];
        let written = marbhttp_h3::encode_varint(val, &mut encoded).expect("valid varint encodes");
        assert!(written <= consumed);
        let (roundtrip_val, roundtrip_consumed) = marbhttp_h3::decode_varint(&encoded[..written]).expect("encoded varint decodes");
        assert_eq!(roundtrip_val, val);
        assert_eq!(roundtrip_consumed, written);
    }
}

#[kani::proof]
fn kani_h2_frame_header_roundtrip() {
    let raw: [u8; 9] = kani::any();
    let hdr = marbhttp_h2::FrameHeader::decode(&raw).expect("9 bytes always decode");
    let mut out = [0u8; 9];
    hdr.encode(&mut out).expect("valid header encodes");
    let decoded = marbhttp_h2::FrameHeader::decode(&out).expect("re-encoded header decodes");
    assert_eq!(decoded, hdr);
}
