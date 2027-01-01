use core::error::Error as _;
use marbhttp_body_secure::digest::{constant_time_eq, DigestVerifier, DigestVerifyError, VerifyDigestBody, VerifyDigestBodyError};
use marbhttp_body_secure::{Body, BodyDigestHasher, BodyFrame, DigestAlgorithms, Full, IterBody, SizeHint};
use marbhttp_header_secure::digest::{ContentDigest, DigestEntry, ReprDigest};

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

    // Invalid digest length rejected (short, empty, oversized)
    let short_digest = ContentDigest::parse(b"sha-256=:AAAA:").unwrap();
    assert_eq!(DigestVerifier::from_content_digest(&short_digest).unwrap_err(), DigestVerifyError::InvalidDigestLength);
    assert_eq!(DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: b"" }]).unwrap_err(), DigestVerifyError::InvalidDigestLength);
    let too_long = [b'A'; 88];
    assert_eq!(DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: &too_long }]).unwrap_err(), DigestVerifyError::InvalidDigestLength);

    // InvalidBase64: bad length % 4, invalid character, non-zero 1-pad bits, non-zero 2-pad bits
    assert_eq!(DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: b"AAA" }]).unwrap_err(), DigestVerifyError::InvalidBase64);
    assert_eq!(DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: b"!!!!" }]).unwrap_err(), DigestVerifyError::InvalidBase64);
    assert_eq!(DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: b"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCR=" }]).unwrap_err(), DigestVerifyError::InvalidBase64);
    assert_eq!(DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: b"AB==" }]).unwrap_err(), DigestVerifyError::InvalidBase64);
    let mut bad_char_44 = *b"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=";
    bad_char_44[5] = b'!';
    assert_eq!(DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: &bad_char_44 }]).unwrap_err(), DigestVerifyError::InvalidBase64);

    // Repeated-key last-wins (RFC 9651 §3.2)
    let last_wins_ok = [DigestEntry { algorithm: b"sha-256", value: b"not-valid-base64!" }, DigestEntry { algorithm: b"sha-256", value: b"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=" }];
    let mut v_lw = DigestVerifier::from_entries(last_wins_ok).unwrap();
    v_lw.update(b"hello");
    assert_eq!(v_lw.verify(), Ok(()));

    let last_wins_bad = [DigestEntry { algorithm: b"sha-256", value: b"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=" }, DigestEntry { algorithm: b"sha-256", value: b"ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=" }];
    let mut v_lwb = DigestVerifier::from_entries(last_wins_bad).unwrap();
    v_lwb.update(b"hello");
    assert_eq!(v_lwb.verify(), Err(DigestVerifyError::DigestMismatch));

    // Dual-algorithm partial mismatch (valid sha-256 + wrong sha-512, and wrong sha-256 + valid sha-512)
    let sha256_abc = cd.get(b"sha-256").unwrap();
    let sha512_abc = cd.get(b"sha-512").unwrap();
    let mut wrong_256 = [0u8; 44];
    wrong_256.copy_from_slice(sha256_abc);
    wrong_256[0] = if wrong_256[0] == b'A' { b'B' } else { b'A' };
    let mut wrong_512 = [0u8; 88];
    wrong_512.copy_from_slice(sha512_abc);
    wrong_512[0] = if wrong_512[0] == b'A' { b'B' } else { b'A' };

    let mut v_partial1 = DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: sha256_abc }, DigestEntry { algorithm: b"sha-512", value: &wrong_512 }]).unwrap();
    v_partial1.update(b"abc");
    assert_eq!(v_partial1.verify(), Err(DigestVerifyError::DigestMismatch));

    let mut v_partial2 = DigestVerifier::from_entries([DigestEntry { algorithm: b"sha-256", value: &wrong_256 }, DigestEntry { algorithm: b"sha-512", value: sha512_abc }]).unwrap();
    v_partial2.update(b"abc");
    assert_eq!(v_partial2.verify(), Err(DigestVerifyError::DigestMismatch));
}

#[test]
fn verify_digest_body_streaming_pass_tamper_and_accessors_no_std() {
    let cd = ContentDigest::parse(b"sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:").unwrap();
    let verifier = DigestVerifier::from_content_digest(&cd).unwrap();
    let mut ok_body = VerifyDigestBody::new(Full::new(b"hello".as_slice()), verifier);
    assert_eq!(ok_body.size_hint(), SizeHint::with_exact(5));
    assert!(!ok_body.is_end_stream());
    assert_eq!(ok_body.inner().size_hint(), SizeHint::with_exact(5));
    assert_eq!(ok_body.inner_mut().size_hint(), SizeHint::with_exact(5));
    assert_eq!(ok_body.next_frame().unwrap(), Some(BodyFrame::Data(b"hello".as_slice())));
    assert_eq!(ok_body.next_frame().unwrap(), None);
    assert!(ok_body.is_end_stream());
    assert_eq!(ok_body.size_hint(), SizeHint::with_exact(0));
    // Re-polling after clean EOF remains Ok(None)
    assert_eq!(ok_body.next_frame().unwrap(), None);
    let inner_after = ok_body.into_inner();
    assert!(inner_after.is_end_stream());

    // Trailers passthrough
    let frames = [Ok::<BodyFrame<&[u8], &[u8]>, ()>(BodyFrame::Data(b"hello")), Ok(BodyFrame::Trailers(b"X-Trl: 1"))];
    let mut trl_body = VerifyDigestBody::from_content_digest(IterBody::new(frames.into_iter()), &cd).unwrap();
    assert_eq!(trl_body.next_frame().unwrap(), Some(BodyFrame::Data(b"hello".as_slice())));
    assert_eq!(trl_body.next_frame().unwrap(), Some(BodyFrame::Trailers(b"X-Trl: 1".as_slice())));
    assert_eq!(trl_body.next_frame().unwrap(), None);
    assert!(trl_body.is_end_stream());

    let mut bad_body = VerifyDigestBody::from_content_digest(Full::new(b"hell0".as_slice()), &cd).unwrap();
    assert_eq!(bad_body.next_frame().unwrap(), Some(BodyFrame::Data(b"hell0".as_slice())));
    assert_eq!(bad_body.next_frame(), Err(VerifyDigestBodyError::Digest(DigestVerifyError::DigestMismatch)));
    assert!(!bad_body.is_end_stream());
    // Latched error persists
    assert_eq!(bad_body.next_frame(), Err(VerifyDigestBodyError::Digest(DigestVerifyError::DigestMismatch)));
    assert!(!bad_body.is_end_stream());

    // VerifyDigestBodyError From / Display / Error::source trait impls
    let from_err: VerifyDigestBodyError<DigestVerifyError> = DigestVerifyError::StreamAborted.into();
    assert_eq!(from_err, VerifyDigestBodyError::Digest(DigestVerifyError::StreamAborted));
    assert_eq!(from_err.source().and_then(|s| s.downcast_ref::<DigestVerifyError>()), Some(&DigestVerifyError::StreamAborted));
    let inner_err: VerifyDigestBodyError<DigestVerifyError> = VerifyDigestBodyError::Inner(DigestVerifyError::InvalidBase64);
    assert_eq!(inner_err.source().and_then(|s| s.downcast_ref::<DigestVerifyError>()), Some(&DigestVerifyError::InvalidBase64));
}

#[test]
fn verify_digest_body_inner_error_latches_stream_aborted_no_std() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TransientErr;
    impl core::fmt::Display for TransientErr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("transient transport error")
        }
    }
    impl core::error::Error for TransientErr {}

    struct TransientBody(u8);
    impl Body for TransientBody {
        type Data = &'static [u8];
        type Trailers = ();
        type Error = TransientErr;
        fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
            self.0 += 1;
            match self.0 {
                1 => Ok(Some(BodyFrame::Data(b"hel"))),
                2 => Err(TransientErr),
                3 => Ok(Some(BodyFrame::Data(b"lo"))),
                _ => Ok(None),
            }
        }
    }

    let cd = ContentDigest::parse(b"sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:").unwrap();
    let mut body = VerifyDigestBody::from_content_digest(TransientBody(0), &cd).unwrap();
    assert_eq!(body.next_frame(), Ok(Some(BodyFrame::Data(b"hel".as_slice()))));
    assert_eq!(body.next_frame(), Err(VerifyDigestBodyError::Inner(TransientErr)));
    assert!(!body.is_end_stream());
    assert_eq!(body.size_hint(), SizeHint::with_exact(0));
    // Subsequent polls must NEVER bypass digest verification or return Ok(None)
    for _ in 0..3 {
        assert_eq!(body.next_frame(), Err(VerifyDigestBodyError::Digest(DigestVerifyError::StreamAborted)));
        assert!(!body.is_end_stream());
    }
}

#[cfg(all(feature = "std", feature = "deflate"))]
#[test]
fn verify_digest_body_end_to_end_with_digest_body_and_codec_body() {
    extern crate alloc;
    use alloc::format;
    use alloc::vec::Vec;
    use marbhttp_body_secure::codec::{CodecBody, GzipDecoder, GzipEncoder};
    use marbhttp_body_secure::DigestBody;

    // Display messages for all DigestVerifyError variants are non-empty and distinct
    let msgs = [
        format!("{}", DigestVerifyError::NoSupportedAlgorithm),
        format!("{}", DigestVerifyError::InvalidBase64),
        format!("{}", DigestVerifyError::InvalidDigestLength),
        format!("{}", DigestVerifyError::DigestMismatch),
        format!("{}", DigestVerifyError::StreamAborted),
    ];
    for (i, m) in msgs.iter().enumerate() {
        assert!(!m.is_empty());
        for (j, other) in msgs.iter().enumerate() {
            if i != j {
                assert_ne!(m, other);
            }
        }
    }
    assert_eq!(format!("{}", VerifyDigestBodyError::<DigestVerifyError>::Digest(DigestVerifyError::StreamAborted)), msgs[4]);
    assert_eq!(format!("{}", VerifyDigestBodyError::Inner(DigestVerifyError::InvalidBase64)), msgs[1]);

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
fn verify_digest_body_fused_channel_abort_and_reader_std_io() {
    use marbhttp_body_secure::{Channel, VerifyDigestReader};
    use std::io::{ErrorKind, Read};

    let cd = ContentDigest::parse(b"sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:").unwrap();
    let rd = ReprDigest::parse(b"sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:").unwrap();

    // Fused Channel abort: inner Channel returns Err once and Ok(None) thereafter; VerifyDigestBody must latch StreamAborted.
    let (tx, rx) = Channel::<Vec<u8>, (), std::io::Error>::new(4);
    tx.send_data(b"hel".to_vec()).unwrap();
    tx.abort(std::io::Error::new(ErrorKind::ConnectionReset, "peer reset")).unwrap();
    let mut vch = VerifyDigestBody::from_content_digest(rx, &cd).unwrap();
    assert_eq!(vch.next_frame().unwrap(), Some(BodyFrame::Data(b"hel".to_vec())));
    let inner_err = vch.next_frame().unwrap_err();
    assert!(matches!(inner_err, VerifyDigestBodyError::Inner(ref e) if e.kind() == ErrorKind::ConnectionReset));
    assert!(!vch.is_end_stream());
    for _ in 0..3 {
        assert!(matches!(vch.next_frame(), Err(VerifyDigestBodyError::Digest(DigestVerifyError::StreamAborted))));
        assert!(!vch.is_end_stream());
    }

    // VerifyDigestReader: empty-buffer read before EOF, accessors, and from_repr_digest
    let mut ok_r = VerifyDigestReader::from_repr_digest(&b"hello"[..], &rd).unwrap();
    assert_eq!(*ok_r.inner(), b"hello".as_slice());
    assert_eq!(ok_r.inner_mut().len(), 5);
    assert_eq!(ok_r.read(&mut []).unwrap(), 0);
    let mut out = Vec::new();
    ok_r.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"hello");
    assert!(ok_r.into_inner().is_empty());

    // VerifyDigestReader::new + exact DigestMismatch error + latching across non-empty and empty buffers
    let mut bad_r = VerifyDigestReader::new(&b"hellX"[..], DigestVerifier::from_content_digest(&cd).unwrap());
    let mut out2 = Vec::new();
    let err = bad_r.read_to_end(&mut out2).unwrap_err();
    crate::common::io::assert_io_err(&err, ErrorKind::InvalidData, &DigestVerifyError::DigestMismatch);
    let err_again = bad_r.read(&mut [0u8; 8]).unwrap_err();
    crate::common::io::assert_io_err(&err_again, ErrorKind::InvalidData, &DigestVerifyError::DigestMismatch);
    let err_empty = bad_r.read(&mut []).unwrap_err();
    crate::common::io::assert_io_err(&err_empty, ErrorKind::InvalidData, &DigestVerifyError::DigestMismatch);

    // VerifyDigestReader latches fatal inner I/O errors so subsequent reads fail with StreamAborted
    let mut fail_r = VerifyDigestReader::from_content_digest(crate::common::io::FailReader::new(ErrorKind::BrokenPipe, "pipe"), &cd).unwrap();
    let io_e = fail_r.read(&mut [0u8; 8]).unwrap_err();
    assert_eq!(io_e.kind(), ErrorKind::BrokenPipe);
    let latched_e = fail_r.read(&mut [0u8; 8]).unwrap_err();
    crate::common::io::assert_io_err(&latched_e, ErrorKind::InvalidData, &DigestVerifyError::StreamAborted);
}

#[test]
fn digest_verifier_rejects_oversized_invalid_base64_as_invalid_base64() {
    use marbhttp_header_secure::digest::DigestEntry;

    // 64 bytes (> 32-byte SHA-256) with invalid Base64 characters must be rejected as InvalidBase64, not InvalidDigestLength
    let bad = DigestEntry { algorithm: b"sha-256", value: b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@@@@AAAA" };
    assert_eq!(DigestVerifier::from_entries([bad]).unwrap_err(), DigestVerifyError::InvalidBase64);
    // Valid 64-byte Base64 (48 decoded bytes != 32) is rejected as InvalidDigestLength
    let oversized_valid = DigestEntry { algorithm: b"sha-256", value: b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
    assert_eq!(DigestVerifier::from_entries([oversized_valid]).unwrap_err(), DigestVerifyError::InvalidDigestLength);
}

#[cfg(feature = "alloc")]
#[test]
fn secure_sse_body_and_body_sse_compose_with_timeout_and_verify_digest() {
    extern crate alloc;
    use crate::clock::CountingClock;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::time::Duration;
    use marbhttp_body_secure::sse::{SecureBodySse, SecureSseBody, SecureSseConfig, SecureSseEncoder, SecureSseEventDecoder};
    use marbhttp_body_secure::{BodyTimeoutConfig, DigestBody, SseBodyItem, TimeoutBody};

    let items = vec![SseBodyItem::keep_alive(), SseBodyItem::data(b"secure-msg")];
    let enc = SecureSseEncoder::new(SecureSseConfig::new());
    let sse_body = SecureSseBody::new(items.into_iter(), enc);
    let mut digested = DigestBody::content_digest(sse_body, DigestAlgorithms::sha256());
    let mut wire = Vec::new();
    let mut cd_hdr = Vec::new();
    while let Some(frame) = digested.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(d) => wire.extend_from_slice(&d),
            BodyFrame::Trailers(t) => cd_hdr = t[0].1.clone(),
        }
    }
    let cd = ContentDigest::parse(&cd_hdr).unwrap();
    let verified = VerifyDigestBody::from_content_digest(Full::new(wire.as_slice()), &cd).unwrap();
    let clk = CountingClock::new(0);
    clk.advance(Duration::from_millis(100));
    let timed = TimeoutBody::new(verified, BodyTimeoutConfig::new(), &clk);
    let mut dec = SecureBodySse::new(timed, SecureSseEventDecoder::new(SecureSseConfig::new()));
    let ev = dec.next_event().unwrap().unwrap();
    assert_eq!(ev.data, b"secure-msg");
    assert!(dec.next_event().unwrap().is_none());
}

#[test]
fn want_unencoded_digest_negotiation() {
    use marbhttp_body::digest::{negotiate_want_unencoded_digest, negotiate_want_unencoded_digests, DigestAlgorithm};
    use marbhttp_header_secure::digest::WantUnencodedDigest;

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
    use marbhttp_header_secure::digest::UnencodedDigest;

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
    use marbhttp_header_secure::digest::UnencodedDigest;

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
            Err(e) => {
                assert_eq!(e, VerifyDigestBodyError::Digest(DigestVerifyError::DigestMismatch));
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
    use marbhttp_header_secure::digest::UnencodedDigest;
    use std::io::Read;

    let header = UnencodedDigest::parse(b"sha-256=:uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=:").unwrap();
    let mut reader = VerifyDigestReader::from_unencoded_digest(&b"hello world"[..], &header).unwrap();
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"hello world");

    let mut bad_reader = VerifyDigestReader::from_unencoded_digest(&b"wrong bytes"[..], &header).unwrap();
    let mut bad_out = Vec::new();
    let err = bad_reader.read_to_end(&mut bad_out).unwrap_err();
    crate::common::io::assert_io_err(&err, std::io::ErrorKind::InvalidData, &DigestVerifyError::DigestMismatch);
}
