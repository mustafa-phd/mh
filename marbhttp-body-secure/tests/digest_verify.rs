use marbhttp_body_secure::digest::{constant_time_eq, DigestVerifier, DigestVerifyError, VerifyDigestBody, VerifyDigestBodyError};
use marbhttp_body_secure::{Body, BodyDigestHasher, BodyFrame, DigestAlgorithms, Full};
use marbhttp_header_secure::digest::{ContentDigest, ReprDigest};

#[test]
fn constant_time_eq_and_verifier_no_std() {
    assert!(constant_time_eq(b"hello", b"hello"));
    assert!(!constant_time_eq(b"hello", b"hellp"));
    assert!(!constant_time_eq(b"hello", b"hell"));

    let payload = b"abc";
    let mut h = BodyDigestHasher::new(DigestAlgorithms::both());
    h.update(payload);
    let computed = h.finalize();
    let mut buf = [0u8; 256];
    let n = computed.format_sfv(&mut buf).unwrap();

    let cd = ContentDigest::parse(&buf[..n]).unwrap();
    let rd = ReprDigest::parse(&buf[..n]).unwrap();

    let mut v1 = DigestVerifier::from_content_digest(&cd).unwrap();
    assert_eq!(v1.algorithms(), DigestAlgorithms::both());
    v1.update(b"a");
    v1.update(b"bc");
    assert_eq!(v1.verify(), Ok(()));

    // Reset and verify mismatch
    let mut v2 = DigestVerifier::from_repr_digest(&rd).unwrap();
    v2.update(b"abd");
    v2.reset();
    v2.update(b"abc");
    assert_eq!(v2.verify(), Ok(()));

    let mut v_bad = DigestVerifier::from_content_digest(&cd).unwrap();
    v_bad.update(b"abd");
    assert_eq!(v_bad.verify(), Err(DigestVerifyError::DigestMismatch));

    // Unsupported-only algorithms rejected
    let legacy = ContentDigest::parse(b"md5=:kAFQmDzST7DWlj99KOF/cg==:, adler32=:BgABAg==:").unwrap();
    assert_eq!(DigestVerifier::from_content_digest(&legacy).unwrap_err(), DigestVerifyError::NoSupportedAlgorithm);

    // Mixed legacy + supported verifies the supported one
    let mixed = ContentDigest::parse(b"md5=:kAFQmDzST7DWlj99KOF/cg==:, sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:").unwrap();
    let mut v_mixed = DigestVerifier::from_content_digest(&mixed).unwrap();
    assert_eq!(v_mixed.algorithms(), DigestAlgorithms::sha256());
    v_mixed.update(b"abc");
    assert_eq!(v_mixed.verify(), Ok(()));

    // Invalid digest length rejected
    let short_digest = ContentDigest::parse(b"sha-256=:AAAA:").unwrap();
    assert_eq!(DigestVerifier::from_content_digest(&short_digest).unwrap_err(), DigestVerifyError::InvalidDigestLength);
}

#[test]
fn verify_digest_body_streaming_pass_and_tamper_no_std() {
    let cd = ContentDigest::parse(b"sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:").unwrap();
    let mut ok_body = VerifyDigestBody::from_content_digest(Full::new(b"hello".as_slice()), &cd).unwrap();
    assert_eq!(ok_body.next_frame().unwrap(), Some(BodyFrame::Data(b"hello".as_slice())));
    assert_eq!(ok_body.next_frame().unwrap(), None);
    assert!(ok_body.is_end_stream());

    let mut bad_body = VerifyDigestBody::from_content_digest(Full::new(b"hell0".as_slice()), &cd).unwrap();
    assert_eq!(bad_body.next_frame().unwrap(), Some(BodyFrame::Data(b"hell0".as_slice())));
    assert_eq!(bad_body.next_frame(), Err(VerifyDigestBodyError::Digest(DigestVerifyError::DigestMismatch)));
    // Latched error persists
    assert_eq!(bad_body.next_frame(), Err(VerifyDigestBodyError::Digest(DigestVerifyError::DigestMismatch)));
}

#[cfg(feature = "alloc")]
#[test]
fn verify_digest_body_end_to_end_with_digest_body_and_codec_body() {
    extern crate alloc;
    use alloc::vec::Vec;
    use marbhttp_body_secure::codec::{CodecBody, GzipDecoder, GzipEncoder};
    use marbhttp_body_secure::DigestBody;

    let plain = b"end-to-end RFC 9530 Content-Digest and Repr-Digest verification over gzip!";

    // 1. Produce gzip wire body with Content-Digest trailer
    let mut producer = DigestBody::content_digest(CodecBody::<_, _, 8192>::new(Full::new(plain.as_slice()), GzipEncoder::new()), DigestAlgorithms::both());
    let mut wire = Vec::new();
    let mut cd_raw = Vec::new();
    while let Some(frame) = producer.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(d) => wire.extend_from_slice(&d),
            BodyFrame::Trailers(t) => cd_raw = t[0].1.clone(),
        }
    }

    // 2. Verify Content-Digest on compressed wire bytes while streaming into GzipDecoder
    let cd = ContentDigest::parse(&cd_raw).unwrap();
    let mut decoded = Vec::new();
    let verified_wire = VerifyDigestBody::from_content_digest(Full::new(wire.as_slice()), &cd).unwrap();
    let mapped_wire = marbhttp_body_secure::MapErr::new(verified_wire, |_| marbhttp_body_secure::codec::CodecError::ChecksumMismatch);
    let mut decompressing = CodecBody::<_, _, 8192>::new(mapped_wire, GzipDecoder::new());
    while let Some(frame) = decompressing.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            decoded.extend_from_slice(&d);
        }
    }
    assert_eq!(decoded, plain);

    // 3. Verify Repr-Digest on decoded representation bytes
    let mut rd_hasher = BodyDigestHasher::sha512();
    rd_hasher.update(plain);
    let rd_raw = rd_hasher.finalize().to_sfv_vec().unwrap();
    let rd = ReprDigest::parse(&rd_raw).unwrap();
    let mut verified_repr = VerifyDigestBody::from_repr_digest(CodecBody::<_, _, 8192>::new(Full::new(wire.as_slice()), GzipDecoder::new()), &rd).unwrap();
    let mut decoded2 = Vec::new();
    while let Some(frame) = verified_repr.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            decoded2.extend_from_slice(&d);
        }
    }
    assert_eq!(decoded2, plain);

    // 4. Corrupt one wire byte -> Content-Digest verification fails
    let mut tampered = wire.clone();
    tampered[0] ^= 0x01;
    let mut bad = VerifyDigestBody::from_content_digest(Full::new(tampered.as_slice()), &cd).unwrap();
    assert!(matches!(bad.next_frame(), Ok(Some(BodyFrame::Data(_)))));
    assert_eq!(bad.next_frame(), Err(VerifyDigestBodyError::Digest(DigestVerifyError::DigestMismatch)));
}

#[cfg(feature = "std")]
#[test]
fn verify_digest_reader_std_io() {
    use marbhttp_body_secure::VerifyDigestReader;
    use std::io::Read;

    let cd = ContentDigest::parse(b"sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:").unwrap();
    let mut ok_r = VerifyDigestReader::from_content_digest(&b"hello"[..], &cd).unwrap();
    let mut out = Vec::new();
    ok_r.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"hello");

    let mut bad_r = VerifyDigestReader::from_content_digest(&b"hellX"[..], &cd).unwrap();
    let mut out2 = Vec::new();
    let err = bad_r.read_to_end(&mut out2).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}
