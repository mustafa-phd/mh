//! Wave 130 regression tests for `marbhttp-body-secure` (shared `dcz` transcoders & `Body::recycle_data`).
#![forbid(unsafe_code)]

#[cfg(feature = "zstd")]
#[test]
fn secure_transcode_dcz_shared_dictionary_roundtrip() {
    use marbhttp_body::codec::{CompressionLevel, ContentEncoding, StreamCodec, ZstdSharedDictionary};
    use marbhttp_body::{HeaderUpdates, TranscodeAction, TranscodePlan};
    use marbhttp_body_secure::SecureTranscodeConfig;

    let dict_bytes = b"{\"tenant\":\"acme\",\"service\":\"checkout\",\"region\":\"eu-central-1\",\"currency\":\"EUR\"}".repeat(16);
    let shared = ZstdSharedDictionary::from_raw(&dict_bytes).unwrap();
    let payload = b"{\"tenant\":\"acme\",\"service\":\"checkout\",\"region\":\"eu-central-1\",\"currency\":\"EUR\",\"total\":4200}";

    let mut cfg = SecureTranscodeConfig::new();
    cfg.policy.allow_dictionary_transcode = true;
    cfg.policy.allowed_client = cfg.policy.allowed_client.with_dcz(true);
    cfg.policy.allowed_origin = cfg.policy.allowed_origin.with_dcz(true);
    cfg.decompression.allowed_encodings = cfg.decompression.allowed_encodings.with_dcz(true);
    let mut enc = cfg.transcoder_for_dcz_encode_shared(shared.clone(), CompressionLevel::Default).unwrap();
    let mut encoded = Vec::new();
    let mut buf = [0u8; 4096];
    let mut pos = 0;
    loop {
        let p = enc.process(&payload[pos..], &mut buf, true).unwrap();
        pos += p.consumed;
        encoded.extend_from_slice(&buf[..p.produced]);
        if p.finished {
            break;
        }
    }

    let mut dec = cfg.transcoder_for_dcz_shared(shared.clone(), ContentEncoding::Identity, CompressionLevel::Default).unwrap();
    let mut decoded = Vec::new();
    pos = 0;
    loop {
        let p = dec.process(&encoded[pos..], &mut buf, true).unwrap();
        pos += p.consumed;
        decoded.extend_from_slice(&buf[..p.produced]);
        if p.finished {
            break;
        }
    }
    assert_eq!(decoded, payload);

    let plan = TranscodePlan {
        origin: ContentEncoding::Dcz,
        target: ContentEncoding::Identity,
        action: TranscodeAction::Decode(ContentEncoding::Dcz),
        headers: HeaderUpdates { content_encoding: None, add_vary_accept_encoding: true, remove_content_length: true, weaken_etag: true },
    };
    let mut dec_plan = cfg.transcoder_for_plan_with_dcz_shared(&plan, shared, CompressionLevel::Default).unwrap();
    let mut decoded2 = Vec::new();
    pos = 0;
    loop {
        let p = dec_plan.process(&encoded[pos..], &mut buf, true).unwrap();
        pos += p.consumed;
        decoded2.extend_from_slice(&buf[..p.produced]);
        if p.finished {
            break;
        }
    }
    assert_eq!(decoded2, payload);
}

#[cfg(feature = "std")]
#[test]
fn verify_digest_and_timeout_body_forward_recycle_data() {
    use marbhttp_body::body::{Body, BodyFrame};
    use marbhttp_body::io::ReadBody;
    use marbhttp_body_secure::digest::{DigestVerifier, VerifyDigestBody};
    use marbhttp_body_secure::timeout::{BodyTimeoutConfig, StdMonotonicClock, TimeoutBody};
    use marbhttp_body_secure::{BodyDigestHasher, DigestAlgorithms};
    use marbhttp_header_secure::digest::ContentDigest;
    use std::io::Cursor;

    let data = vec![0x42u8; 16_384];
    let mut h = BodyDigestHasher::new(DigestAlgorithms::sha256());
    h.update(&data);
    let computed = h.finalize();
    let mut hdr_buf = [0u8; 256];
    let hdr_len = computed.format_sfv(&mut hdr_buf).unwrap();
    let parsed = ContentDigest::parse(&hdr_buf[..hdr_len]).unwrap();
    let verifier = DigestVerifier::from_content_digest(&parsed).unwrap();

    let rb = ReadBody::<_, 4096>::with_exact_len(Cursor::new(data.as_slice()), data.len() as u64);
    let vb = VerifyDigestBody::new(rb, verifier);
    let mut tb = TimeoutBody::new(vb, BodyTimeoutConfig::new(), StdMonotonicClock::new());

    let f1 = match tb.next_frame().unwrap().unwrap() {
        BodyFrame::Data(v) => v,
        BodyFrame::Trailers(_) => panic!("unexpected trailers"),
    };
    let ptr1 = f1.as_ptr();
    tb.recycle_data(f1);
    let f2 = match tb.next_frame().unwrap().unwrap() {
        BodyFrame::Data(v) => v,
        BodyFrame::Trailers(_) => panic!("unexpected trailers"),
    };
    assert_eq!(f2.as_ptr(), ptr1, "TimeoutBody + VerifyDigestBody must forward recycle_data to ReadBody");
}
