//! Wave 107-2 integration tests for `Unencoded-Digest` / `Want-Unencoded-Digest`
//! negotiation, emission (`DigestBody`), and constant-time verification (`DigestVerifier`,
//! `VerifyDigestBody`, `VerifyDigestReader`).

use marbhttp_body::digest::{negotiate_want_unencoded_digest, negotiate_want_unencoded_digests, DigestAlgorithm};
use marbhttp_body_secure::digest::{DigestVerifier, DigestVerifyError};
use marbhttp_header_secure::digest::{UnencodedDigest, WantUnencodedDigest};

#[test]
fn want_unencoded_digest_negotiation() {
    let want = WantUnencodedDigest::parse(b"sha-256=3, sha-512=7, md5=9").unwrap();
    assert_eq!(negotiate_want_unencoded_digest(&want), Some(DigestAlgorithm::Sha512));
    let all = negotiate_want_unencoded_digests(&want);
    assert!(all.contains(DigestAlgorithm::Sha256));
    assert!(all.contains(DigestAlgorithm::Sha512));
    assert!(!all.is_empty());

    let want_zero = WantUnencodedDigest::parse(b"sha-256=0, sha-512=0").unwrap();
    assert_eq!(negotiate_want_unencoded_digest(&want_zero), None);
    assert!(negotiate_want_unencoded_digests(&want_zero).is_empty());
}

#[test]
fn unencoded_digest_verifier_roundtrip() {
    // RFC 9530 sha-256 of b"hello world"
    let header = UnencodedDigest::parse(b"sha-256=:uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=:").unwrap();
    let mut verifier = DigestVerifier::from_unencoded_digest(&header).unwrap();
    verifier.update(b"hello ");
    verifier.update(b"world");
    assert!(verifier.verify().is_ok());

    let mut bad = DigestVerifier::from_unencoded_digest(&header).unwrap();
    bad.update(b"hello world!");
    assert_eq!(bad.verify(), Err(DigestVerifyError::DigestMismatch));
}

#[cfg(feature = "alloc")]
#[test]
fn digest_body_and_verify_digest_body_unencoded_digest() {
    use marbhttp_body::digest::DigestBody;
    use marbhttp_body_secure::digest::VerifyDigestBody;
    use marbhttp_body_secure::{Body, BodyFrame, Full};

    let payload = b"unencoded-digest-test-payload-12345";
    let mut db = DigestBody::sha256_unencoded_digest(Full::new(payload.as_slice()));
    let mut data = alloc::vec::Vec::new();
    let mut digest_hdr = None;
    while let Some(frame) = db.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(chunk) => data.extend_from_slice(chunk),
            BodyFrame::Trailers(tr) => {
                for (k, v) in tr {
                    if k.eq_ignore_ascii_case(b"unencoded-digest") {
                        digest_hdr = Some(v.clone());
                    }
                }
            }
        }
    }
    assert_eq!(data, payload);
    let hdr_val = digest_hdr.expect("expected unencoded-digest trailer");
    let parsed = UnencodedDigest::parse(&hdr_val).unwrap();

    // Verify matching payload
    let mut vb = VerifyDigestBody::from_unencoded_digest(Full::new(payload.as_slice()), &parsed).unwrap();
    let mut vdata = alloc::vec::Vec::new();
    while let Some(frame) = vb.next_frame().unwrap() {
        if let BodyFrame::Data(chunk) = frame {
            vdata.extend_from_slice(chunk);
        }
    }
    assert_eq!(vdata, payload);

    // Verify tampered payload fails
    let mut vb_bad = VerifyDigestBody::from_unencoded_digest(Full::new(b"tampered".as_slice()), &parsed).unwrap();
    let mut saw_err = false;
    loop {
        match vb_bad.next_frame() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                saw_err = true;
                break;
            }
        }
    }
    assert!(saw_err);
}

#[cfg(feature = "std")]
#[test]
fn verify_digest_reader_unencoded_digest() {
    use marbhttp_body_secure::digest::VerifyDigestReader;
    use std::io::Read;

    let header = UnencodedDigest::parse(b"sha-256=:uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=:").unwrap();
    let mut reader = VerifyDigestReader::from_unencoded_digest(&b"hello world"[..], &header).unwrap();
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"hello world");

    let mut bad_reader = VerifyDigestReader::from_unencoded_digest(&b"wrong bytes"[..], &header).unwrap();
    let mut bad_out = Vec::new();
    assert!(bad_reader.read_to_end(&mut bad_out).is_err());
}
