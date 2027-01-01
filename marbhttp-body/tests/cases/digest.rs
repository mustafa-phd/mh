use marbhttp_body::digest::{
    encode_digest_sha256, encode_digest_sha512, negotiate_want_content_digest, negotiate_want_content_digests, negotiate_want_repr_digest, negotiate_want_repr_digests, BodyDigestHasher, ComputedDigests, DigestAlgorithm,
    DigestAlgorithms, DigestHeaderKind, Sha256, Sha512,
};
use marbhttp_body::SliceSink;
use marbhttp_header_secure::digest::{ContentDigest, DigestError, ReprDigest, WantContentDigest, WantReprDigest};

fn hex_encode<const N: usize>(bytes: &[u8; N]) -> [u8; 128] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 128];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    out
}

#[test]
fn sha256_fips_180_4_vectors_and_streaming() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
    ];
    for &(input, expected_hex) in cases {
        let one_shot = Sha256::digest(input);
        let hex = hex_encode(&one_shot);
        assert_eq!(&hex[..64], expected_hex.as_bytes());

        // Byte-by-byte streaming
        let mut h = Sha256::new();
        for b in input {
            h.update(core::slice::from_ref(b));
        }
        assert_eq!(h.finalize(), one_shot);

        // Irregular chunk sizes + finalize_reset reuse
        let mut h2 = Sha256::new();
        for step in [3usize, 7, 17, 63, 64, 65] {
            for chunk in input.chunks(step) {
                h2.update(chunk);
            }
            assert_eq!(h2.finalize_reset(), one_shot);
        }
    }

    // NIST FIPS 180-4 long test: 1,000,000 repetitions of 'a'
    let mut h = Sha256::new();
    let block = [b'a'; 1000];
    for _ in 0..1000 {
        h.update(&block);
    }
    let hex = hex_encode(&h.finalize());
    assert_eq!(&hex[..64], b"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

#[test]
fn sha512_fips_180_4_vectors_and_streaming() {
    let cases: &[(&[u8], &str)] = &[
        (b"", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
        (b"abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445"),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        ),
    ];
    for &(input, expected_hex) in cases {
        let one_shot = Sha512::digest(input);
        let hex = hex_encode(&one_shot);
        assert_eq!(&hex[..128], expected_hex.as_bytes());

        let mut h = Sha512::new();
        for b in input {
            h.update(core::slice::from_ref(b));
        }
        assert_eq!(h.finalize(), one_shot);

        let mut h2 = Sha512::new();
        for step in [5usize, 19, 127, 128, 129] {
            for chunk in input.chunks(step) {
                h2.update(chunk);
            }
            assert_eq!(h2.finalize_reset(), one_shot);
        }
    }

    // NIST FIPS 180-4 long test: 1,000,000 repetitions of 'a'
    let mut h = Sha512::new();
    let block = [b'a'; 1000];
    for _ in 0..1000 {
        h.update(&block);
    }
    let hex = hex_encode(&h.finalize());
    assert_eq!(&hex[..128], b"e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");
}

#[test]
fn sha256_and_sha512_oneshot_matches_streaming_boundaries_and_large_payloads() {
    let mut payload = [0u8; 65_536];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i.wrapping_mul(131).wrapping_add(17) & 0xff) as u8;
    }

    // Exhaustive lengths 0..=260 cover every SHA-256 (55/56/63/64/65/119/120/128)
    // and SHA-512 (111/112/127/128/129/239/240/256) block and padding boundary.
    for len in 0..=260usize {
        let slice = &payload[..len];
        let mut h256 = Sha256::new();
        for chunk in slice.chunks(19) {
            h256.update(chunk);
        }
        assert_eq!(Sha256::digest(slice), h256.finalize(), "sha256 mismatch at len={len}");

        let mut h512 = Sha512::new();
        for chunk in slice.chunks(29) {
            h512.update(chunk);
        }
        assert_eq!(Sha512::digest(slice), h512.finalize(), "sha512 mismatch at len={len}");
    }

    // Multi-kilobyte through 65,536-byte payloads with irregular streaming chunk sizes.
    for &len in &[511usize, 512, 1023, 1024, 1025, 4095, 4096, 16_383, 16_384, 16_385, 65_535, 65_536] {
        let slice = &payload[..len];
        let mut h256 = Sha256::new();
        for chunk in slice.chunks(97) {
            h256.update(chunk);
        }
        assert_eq!(Sha256::digest(slice), h256.finalize(), "sha256 mismatch at len={len}");

        let mut h512 = Sha512::new();
        for chunk in slice.chunks(193) {
            h512.update(chunk);
        }
        assert_eq!(Sha512::digest(slice), h512.finalize(), "sha512 mismatch at len={len}");
    }
}

#[test]
fn rfc9530_sfv_formatting_and_want_negotiation_no_std() {
    // RFC 9530 §2 example: b"{\"hello\": [42, 42]}"
    let payload = b"{\"hello\": [42, 42]}";
    let mut h = BodyDigestHasher::new(DigestAlgorithms::both());
    h.update(&payload[..7]);
    h.update(&payload[7..]);
    let computed = h.finalize();
    assert_eq!(computed.sha256(), Some(&Sha256::digest(payload)));
    assert_eq!(computed.sha512(), Some(&Sha512::digest(payload)));

    let mut buf = [0u8; ComputedDigests::MAX_SFV_LEN];
    let n = computed.format_sfv(&mut buf).unwrap();
    let cd = ContentDigest::parse(&buf[..n]).unwrap();
    let rd = ReprDigest::parse(&buf[..n]).unwrap();
    assert!(cd.get(b"sha-256").is_some());
    assert!(cd.get(b"sha-512").is_some());
    assert_eq!(cd.get(b"sha-256"), rd.get(b"sha-256"));
    assert_eq!(cd.get(b"sha-512"), rd.get(b"sha-512"));

    // Standalone single-algorithm helpers
    let mut s256 = [0u8; 64];
    let mut sink256 = SliceSink::new(&mut s256);
    let n256 = encode_digest_sha256(&Sha256::digest(b"abc"), &mut sink256).unwrap();
    assert_eq!(&s256[..n256], b"sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:");

    let mut s512 = [0u8; 128];
    let mut sink512 = SliceSink::new(&mut s512);
    let n512 = encode_digest_sha512(&Sha512::digest(b"abc"), &mut sink512).unwrap();
    assert!(ContentDigest::parse(&s512[..n512]).unwrap().get(b"sha-512").is_some());

    // Want-Content-Digest / Want-Repr-Digest negotiation
    let w1 = WantContentDigest::parse(b"sha-512=3, sha-256=10").unwrap();
    assert_eq!(negotiate_want_content_digest(&w1), Some(DigestAlgorithm::Sha256));
    assert_eq!(negotiate_want_content_digests(&w1), DigestAlgorithms::both());

    let w2 = WantReprDigest::parse(b"md5=10, sha-512=7, sha-256=0").unwrap();
    assert_eq!(negotiate_want_repr_digest(&w2), Some(DigestAlgorithm::Sha512));
    assert_eq!(negotiate_want_repr_digests(&w2), DigestAlgorithms::sha512());

    let w3 = WantContentDigest::parse(b"md5=5, sha=3, sha-256=0").unwrap();
    assert_eq!(negotiate_want_content_digest(&w3), None);
    assert!(negotiate_want_content_digests(&w3).is_empty());

    // Tie-breaking: equal non-zero weights prefer sha-256
    let w_tie_cd = WantContentDigest::parse(b"sha-512=5, sha-256=5").unwrap();
    assert_eq!(negotiate_want_content_digest(&w_tie_cd), Some(DigestAlgorithm::Sha256));
    assert_eq!(negotiate_want_content_digests(&w_tie_cd), DigestAlgorithms::both());
    let w_tie_rd = WantReprDigest::parse(b"sha-256=8, sha-512=8").unwrap();
    assert_eq!(negotiate_want_repr_digest(&w_tie_rd), Some(DigestAlgorithm::Sha256));
    assert_eq!(negotiate_want_repr_digests(&w_tie_rd), DigestAlgorithms::both());

    // DigestAlgorithm metadata methods
    assert_eq!(DigestAlgorithm::Sha256.as_sfv_key(), b"sha-256");
    assert_eq!(DigestAlgorithm::Sha256.as_str(), "sha-256");
    assert_eq!(DigestAlgorithm::Sha256.digest_len(), 32);
    assert_eq!(DigestAlgorithm::Sha256.base64_len(), 44);
    assert_eq!(DigestAlgorithm::Sha512.as_sfv_key(), b"sha-512");
    assert_eq!(DigestAlgorithm::Sha512.as_str(), "sha-512");
    assert_eq!(DigestAlgorithm::Sha512.digest_len(), 64);
    assert_eq!(DigestAlgorithm::Sha512.base64_len(), 88);
    assert_eq!(DigestAlgorithm::from_sfv_key(b"sha-256"), Some(DigestAlgorithm::Sha256));
    assert_eq!(DigestAlgorithm::from_sfv_key(b"sha-512"), Some(DigestAlgorithm::Sha512));
    assert_eq!(DigestAlgorithm::from_sfv_key(b"md5"), None);

    // DigestHeaderKind names
    assert_eq!(DigestHeaderKind::ContentDigest.header_name(), b"Content-Digest");
    assert_eq!(DigestHeaderKind::ContentDigest.lowercase_name(), b"content-digest");
    assert_eq!(DigestHeaderKind::ReprDigest.header_name(), b"Repr-Digest");
    assert_eq!(DigestHeaderKind::ReprDigest.lowercase_name(), b"repr-digest");

    // DigestAlgorithms default and from_algorithm
    assert_eq!(DigestAlgorithms::default(), DigestAlgorithms::sha256());
    assert_eq!(DigestAlgorithms::from_algorithm(DigestAlgorithm::Sha256), DigestAlgorithms::sha256());
    assert_eq!(DigestAlgorithms::from_algorithm(DigestAlgorithm::Sha512), DigestAlgorithms::sha512());
    assert!(DigestAlgorithms::none().is_empty());
    assert!(!DigestAlgorithms::default().is_empty());

    // BodyDigestHasher::{algorithms, reset} & ComputedDigests::is_empty
    let mut hr = BodyDigestHasher::new(DigestAlgorithms::both());
    assert_eq!(hr.algorithms(), DigestAlgorithms::both());
    hr.update(b"discard-me");
    hr.reset();
    hr.update(payload);
    let recomputed = hr.finalize();
    assert!(!recomputed.is_empty());
    assert_eq!(recomputed, computed);

    let empty_computed = BodyDigestHasher::new(DigestAlgorithms::none()).finalize();
    assert!(empty_computed.is_empty());
    let mut empty_buf = [0u8; 32];
    assert_eq!(empty_computed.format_sfv(&mut empty_buf), Err(DigestError::Empty));
}

#[cfg(feature = "deflate")]
#[test]
fn digest_body_single_pass_and_codec_body_composition() {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;
    use marbhttp_body::codec::{CodecBody, GzipDecoder, GzipEncoder};
    use marbhttp_body::{Body, BodyFrame, DigestBody, Full, IterBody};

    // Multi-chunk streaming body with both sha-256 and sha-512
    let frames = [Ok::<BodyFrame<&[u8], Vec<(Vec<u8>, Vec<u8>)>>, ()>(BodyFrame::Data(b"hello ")), Ok(BodyFrame::Data(b"rfc9530")), Ok(BodyFrame::Trailers(vec![(b"X-Custom".to_vec(), b"1".to_vec())]))];
    let mut body = DigestBody::content_digest(IterBody::new(frames.into_iter()), DigestAlgorithms::both());
    let mut collected = Vec::new();
    let mut trailers = Vec::new();
    while let Some(frame) = body.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(d) => collected.extend_from_slice(d),
            BodyFrame::Trailers(t) => trailers.extend(t),
        }
    }
    assert!(body.is_end_stream());
    assert_eq!(collected, b"hello rfc9530");
    assert_eq!(trailers.len(), 2);
    assert_eq!(trailers[0], (b"X-Custom".to_vec(), b"1".to_vec()));
    assert_eq!(trailers[1].0, b"Content-Digest");
    let cd = ContentDigest::parse(&trailers[1].1).unwrap();
    assert!(cd.get(b"sha-256").is_some());
    assert!(cd.get(b"sha-512").is_some());

    // Compose with CodecBody: Content-Digest over compressed wire bytes vs Repr-Digest over plaintext
    let plain = b"streaming digest composition with gzip compression!!";
    let mut wire_body = DigestBody::sha256_content_digest(CodecBody::<_, _, 8192>::new(Full::new(plain.as_slice()), GzipEncoder::new()));
    let mut compressed = Vec::new();
    let mut cd_val = Vec::new();
    while let Some(frame) = wire_body.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(d) => compressed.extend_from_slice(&d),
            BodyFrame::Trailers(t) => cd_val = t[0].1.clone(),
        }
    }
    let expected_cd = {
        let mut h = BodyDigestHasher::sha256();
        h.update(&compressed);
        h.finalize().to_sfv_vec().unwrap()
    };
    assert_eq!(cd_val, expected_cd);

    let mut repr_body = DigestBody::sha256_repr_digest(CodecBody::<_, _, 8192>::new(Full::new(compressed.as_slice()), GzipDecoder::new()));
    let mut decoded = Vec::new();
    let mut rd_val = Vec::new();
    while let Some(frame) = repr_body.next_frame().unwrap() {
        match frame {
            BodyFrame::Data(d) => decoded.extend_from_slice(&d),
            BodyFrame::Trailers(t) => rd_val = t[0].1.clone(),
        }
    }
    assert_eq!(decoded, plain);
    let expected_rd = {
        let mut h = BodyDigestHasher::sha256();
        h.update(plain);
        h.finalize().to_sfv_vec().unwrap()
    };
    assert_eq!(rd_val, expected_rd);
    assert_ne!(cd_val, rd_val);

    // ComputedDigests::to_sfv_string
    let mut h_str = BodyDigestHasher::sha256();
    h_str.update(b"abc");
    assert_eq!(h_str.finalize().to_sfv_string().unwrap(), "sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:");
    assert_eq!(BodyDigestHasher::new(DigestAlgorithms::none()).finalize().to_sfv_string(), Err(DigestError::Empty));

    // DigestBody SHA-512 content/repr paths, none() path, and accessors
    let mut sha512_cd = DigestBody::sha512_content_digest(Full::new(b"abc".as_slice()));
    assert_eq!(sha512_cd.size_hint(), marbhttp_body::SizeHint::with_exact(3));
    assert_eq!(sha512_cd.inner().size_hint(), marbhttp_body::SizeHint::with_exact(3));
    assert_eq!(sha512_cd.inner_mut().size_hint(), marbhttp_body::SizeHint::with_exact(3));
    assert_eq!(sha512_cd.next_frame().unwrap(), Some(BodyFrame::Data(b"abc".as_slice())));
    let Some(BodyFrame::Trailers(t512_cd)) = sha512_cd.next_frame().unwrap() else { panic!("expected sha-512 Content-Digest trailer") };
    assert_eq!(t512_cd.len(), 1);
    assert_eq!(t512_cd[0].0, b"Content-Digest");
    assert!(ContentDigest::parse(&t512_cd[0].1).unwrap().get(b"sha-512").is_some());
    assert_eq!(sha512_cd.next_frame().unwrap(), None);
    assert!(sha512_cd.into_inner().is_end_stream());

    let mut sha512_rd = DigestBody::sha512_repr_digest(Full::new(b"abc".as_slice()));
    assert_eq!(sha512_rd.next_frame().unwrap(), Some(BodyFrame::Data(b"abc".as_slice())));
    let Some(BodyFrame::Trailers(t512_rd)) = sha512_rd.next_frame().unwrap() else { panic!("expected sha-512 Repr-Digest trailer") };
    assert_eq!(t512_rd.len(), 1);
    assert_eq!(t512_rd[0].0, b"Repr-Digest");
    assert!(ReprDigest::parse(&t512_rd[0].1).unwrap().get(b"sha-512").is_some());
    assert_eq!(sha512_rd.next_frame().unwrap(), None);

    let mut none_body = DigestBody::content_digest(Full::new(b"abc".as_slice()), DigestAlgorithms::none());
    assert_eq!(none_body.next_frame().unwrap(), Some(BodyFrame::Data(b"abc".as_slice())));
    assert_eq!(none_body.next_frame().unwrap(), None);
    assert!(none_body.is_end_stream());
}

#[cfg(feature = "std")]
#[test]
fn digest_reader_and_writer_std_io() {
    use marbhttp_body::{DigestReader, DigestWriter};
    use std::io::{Read, Write};

    let payload = b"streaming std::io reader and writer digest test payload";
    let mut reader = DigestReader::new(&payload[..], DigestAlgorithms::both());
    let mut read_buf = Vec::new();
    let mut tmp = [0u8; 7];
    loop {
        let n = reader.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        read_buf.extend_from_slice(&tmp[..n]);
    }
    let (_, rd_digests) = reader.finalize();
    assert_eq!(read_buf, payload);
    assert_eq!(rd_digests.sha256(), Some(&Sha256::digest(payload)));
    assert_eq!(rd_digests.sha512(), Some(&Sha512::digest(payload)));

    let mut writer = DigestWriter::new(Vec::new(), DigestAlgorithms::both());
    for chunk in payload.chunks(11) {
        writer.write_all(chunk).unwrap();
    }
    writer.flush().unwrap();
    let (written, wr_digests) = writer.finalize();
    assert_eq!(written, payload);
    assert_eq!(wr_digests, rd_digests);

    // DigestReader and DigestWriter convenience constructors & accessors
    let mut r256 = DigestReader::sha256(&b"abc"[..]);
    assert_eq!(r256.hasher().algorithms(), DigestAlgorithms::sha256());
    assert_eq!(*r256.inner(), b"abc".as_slice());
    assert_eq!(r256.inner_mut().len(), 3);
    let inner_r = r256.into_inner();
    assert_eq!(inner_r, b"abc");

    let mut r512 = DigestReader::sha512(&b"abc"[..]);
    let mut out512 = Vec::new();
    r512.read_to_end(&mut out512).unwrap();
    assert_eq!(r512.finalize().1.sha512(), Some(&Sha512::digest(b"abc")));

    let mut w256 = DigestWriter::sha256(Vec::new());
    assert_eq!(w256.hasher().algorithms(), DigestAlgorithms::sha256());
    w256.write_all(b"abc").unwrap();
    assert_eq!(w256.inner().as_slice(), b"abc");
    w256.inner_mut().push(b'!');
    assert_eq!(w256.into_inner(), b"abc!");

    let mut w512 = DigestWriter::sha512(Vec::new());
    w512.write_all(b"abc").unwrap();
    let (w_inner, w_dig) = w512.finalize();
    assert_eq!(w_inner, b"abc");
    assert_eq!(w_dig.sha512(), Some(&Sha512::digest(b"abc")));
}
