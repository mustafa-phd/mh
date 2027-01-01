//! Behavioral coverage tests for `oneshot_lz77_scan_chunked` and public APIs across `marbhttp-body`.

#[cfg(feature = "alloc")]
use marbhttp_body::body::{Body, BodyFrame, Empty, Full};
use marbhttp_body::codec::{negotiate_transcoding, AcceptEncoding, AllowedEncodings, BoundedDecoder, CodecError, ContentEncoding, DecompressionGuardConfig, IdentityCodec, StreamCodec, TranscodePolicy};
#[cfg(feature = "alloc")]
use marbhttp_body::codec::{TranscodeBody, TranscodeData};
#[cfg(feature = "alloc")]
use marbhttp_body::digest::DigestBody;
use marbhttp_body::digest::{encode_sha256_base64, encode_sha512_base64, BodyDigestHasher, DigestAlgorithms, Sha256, Sha512};
use marbhttp_body::form::{FormConfig, FormDecoder};
#[cfg(feature = "alloc")]
use marbhttp_body::multipart::BodyMultipart;
use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartEncoder};
use marbhttp_body::ndjson::{NdjsonConfig, NdjsonEncoder, NdjsonFormat};
#[cfg(feature = "alloc")]
use marbhttp_body::sse::SseEventDecoder;
use marbhttp_body::sse::{SseConfig, SseDecoder};
use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, ChunkedEncoder, Framing, RequestMethod, SizeHint, Step};
use marbhttp_header_secure::{validate_request_headers_strict, validate_response_headers, Header, SecureConfig, SecureOutcome, SecureResponseOutcome, Span};

#[test]
fn no_std_codec_guard_and_allowed_encodings_behavior() {
    let custom = AllowedEncodings::none().with_identity(true).with_gzip(true).with_deflate(false).with_zstd(true).with_br(false);
    assert!(custom.allows(ContentEncoding::Identity));
    assert!(custom.allows(ContentEncoding::Gzip));
    assert!(!custom.allows(ContentEncoding::Deflate));
    assert!(custom.allows(ContentEncoding::Zstd));
    assert!(!custom.allows(ContentEncoding::Br));

    let flipped = custom.with_deflate(true).with_br(true).with_gzip(false).with_identity(false).with_zstd(false);
    assert!(!flipped.allows(ContentEncoding::Identity));
    assert!(!flipped.allows(ContentEncoding::Gzip));
    assert!(flipped.allows(ContentEncoding::Deflate));
    assert!(!flipped.allows(ContentEncoding::Zstd));
    assert!(flipped.allows(ContentEncoding::Br));

    let mut dec = BoundedDecoder::new(IdentityCodec::new(), DecompressionGuardConfig::new().with_max_output_bytes(10));
    let mut out = [0u8; 16];
    let p = dec.process(b"hello", &mut out, false).unwrap();
    assert_eq!((p.consumed, p.produced, &out[..p.produced]), (5, 5, b"hello".as_slice()));
    assert_eq!((dec.guard().in_bytes(), dec.guard().out_bytes()), (5, 5));

    let err = dec.process(b"123456", &mut out, true).unwrap_err();
    assert_eq!(err, CodecError::DecompressedTooLarge);
}

#[test]
fn no_std_digest_algorithms_sfv_and_repr_digest_body() {
    let algs = DigestAlgorithms::none().with_sha256(true).with_sha512(true);
    let sha256_only = algs.with_sha512(false);
    assert_eq!(sha256_only, DigestAlgorithms::sha256());

    let d256 = Sha256::digest(b"hello");
    let d512 = Sha512::digest(b"hello");
    let b256 = encode_sha256_base64(&d256);
    let b512 = encode_sha512_base64(&d512);
    assert_eq!(&b256, b"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=");
    assert_eq!(b512.len(), 88);

    #[cfg(feature = "alloc")]
    {
        let mut body = DigestBody::repr_digest(Full::new(b"hello".as_slice()), algs);
        assert!(matches!(body.next_frame().unwrap(), Some(BodyFrame::Data(b)) if b == b"hello"));
        assert!(matches!(body.next_frame().unwrap(), Some(BodyFrame::Trailers(_))));
        assert!(body.next_frame().unwrap().is_none());
    }

    let mut hasher = BodyDigestHasher::new(algs);
    hasher.update(b"hello");
    let computed = hasher.finalize();
    let mut sfv_buf = [0u8; 256];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut sfv_buf);
    let n = computed.encode_sfv(&mut sink).unwrap();
    let sfv = core::str::from_utf8(&sfv_buf[..n]).unwrap();
    assert!(sfv.contains("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"));
    assert!(sfv.contains("sha-512=:"));
}

#[test]
fn no_std_chunked_trailers_policy_swap_and_secure_outcomes() {
    // ResumableTrailerEncoder::next_vectored -> VectoredTrailer::write_to incremental writes
    let trailers = [(b"x-digest".as_slice(), b"sha256=ok".as_slice())];
    let mut ce_vt = ChunkedEncoder::new();
    let mut rte_vt = ce_vt.resumable_trailers(&trailers).unwrap();
    let mut assembled = [0u8; 64];
    let mut pos = 0;
    while let Some(mut vt) = rte_vt.next_vectored().unwrap() {
        while !vt.is_empty() {
            let mut small = [0u8; 5];
            let n = vt.write_to(&mut small);
            assert!(n > 0);
            assembled[pos..pos + n].copy_from_slice(&small[..n]);
            pos += n;
        }
    }
    assert_eq!(&assembled[..pos], b"0\r\nx-digest: sha256=ok\r\n\r\n");

    // ResumableTrailerEncoder::write_to incremental writes
    let trailers2 = [(b"x-a".as_slice(), b"1".as_slice()), (b"x-b".as_slice(), b"two".as_slice())];
    let mut ce_r = ChunkedEncoder::new();
    let mut rte = ce_r.resumable_trailers(&trailers2).unwrap();
    let mut rbuf = [0u8; 64];
    let mut rpos = 0;
    while !rte.is_finished() {
        let mut small = [0u8; 4];
        let n = rte.write_to(&mut small).unwrap();
        assert!(n > 0);
        rbuf[rpos..rpos + n].copy_from_slice(&small[..n]);
        rpos += n;
    }
    assert_eq!(&rbuf[..rpos], b"0\r\nx-a: 1\r\nx-b: two\r\n\r\n");

    // ChunkedEncoder::swap_policy + policy() and BodyEncoder::swap_policy + policy()
    let ce = ChunkedEncoder::with_policy(());
    let _: () = ce.policy();
    let (ce2, _prev_ce) = ce.swap_policy(());
    let _: () = ce2.policy();

    let be = BodyEncoder::with_policy(Framing::Chunked, ());
    let _: () = be.policy();
    let (be2, _prev_be) = be.swap_policy(());
    let _: () = be2.policy();

    // SizeHint::lower
    let hint = SizeHint::with_exact(42);
    assert_eq!(hint.lower(), 42);

    // BodyDecoder::from_secure_outcome & from_secure_response_outcome
    let req_buf = b"POST /submit HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n";
    let req_hdrs = [
        Header { name: Span { off: 23, len: 4 }, value: Span { off: 29, len: 6 } },
        Header { name: Span { off: 37, len: 14 }, value: Span { off: 53, len: 1 } },
        Header { name: Span { off: 56, len: 6 }, value: Span { off: 64, len: 12 } },
    ];
    let req_meta = validate_request_headers_strict(req_buf, &req_hdrs, &SecureConfig::new(), Some(Span { off: 5, len: 7 }), 1, Some(Span { off: 0, len: 4 })).unwrap();
    let req_out = SecureOutcome::_from_meta(req_buf.len(), Span { off: 0, len: 4 }, Span { off: 5, len: 7 }, 1, req_hdrs.len(), req_meta);
    let mut req_dec = BodyDecoder::from_secure_outcome(&req_out, BodyConfig::new()).unwrap();
    assert_eq!(req_dec.framing(), Framing::ContentLength(4));
    assert!(req_dec.expects_100_continue());
    assert!(!req_dec.can_keep_alive());
    assert_eq!(req_dec.step(b"abcd").unwrap(), Step::Data { data: b"abcd", consumed: 4 });
    assert_eq!(req_dec.step(b"").unwrap(), Step::End { consumed: 0, trailers: b"" });
    assert!(req_dec.can_keep_alive());

    let resp_buf = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n";
    let resp_hdrs = [Header { name: Span { off: 17, len: 14 }, value: Span { off: 33, len: 1 } }, Header { name: Span { off: 36, len: 10 }, value: Span { off: 48, len: 5 } }];
    let resp_meta = validate_response_headers(resp_buf, &resp_hdrs, &SecureConfig::new(), 1, Some(200)).unwrap();
    let resp_out = SecureResponseOutcome::_from_meta(resp_buf.len(), 1, 200, Span { off: 13, len: 2 }, resp_hdrs.len(), resp_meta);
    let mut resp_dec = BodyDecoder::from_secure_response_outcome(&resp_out, RequestMethod::Other, BodyConfig::new()).unwrap();
    assert_eq!(resp_dec.framing(), Framing::ContentLength(3));
    assert!(!resp_dec.can_keep_alive());
    assert_eq!(resp_dec.step(b"xyz").unwrap(), Step::Data { data: b"xyz", consumed: 3 });

    let head_resp_dec = BodyDecoder::from_secure_response_outcome(&resp_out, RequestMethod::Head, BodyConfig::new()).unwrap();
    assert_eq!(head_resp_dec.framing(), Framing::NoBody);
}

#[test]
fn no_std_form_sse_ndjson_multipart_and_transcode_accessors() {
    let fcfg = FormConfig::new().with_max_fields(7);
    let fdec = FormDecoder::new(fcfg);
    assert_eq!((fdec.policy().max_fields, fdec.secure_config().max_fields), (7, 7));

    let scfg = SseConfig::new().with_max_line_bytes(512);
    let sdec = SseDecoder::new(scfg);
    assert_eq!((sdec.policy().max_line_bytes, sdec.secure_config().max_line_bytes), (512, 512));
    #[cfg(feature = "alloc")]
    {
        let sedec = SseEventDecoder::new(scfg);
        assert_eq!((sedec.policy().max_line_bytes, sedec.secure_config().max_line_bytes), (512, 512));
    }

    let mcfg = MultipartConfig::new().with_max_parts(9);
    let mdec = MultipartDecoder::new(b"bnd", mcfg).unwrap();
    assert_eq!((mdec.policy().max_parts, mdec.secure_config().max_parts), (9, 9));
    #[cfg(feature = "alloc")]
    {
        let mut bm: BodyMultipart<Empty<&[u8]>, _, 256> = mdec.into_body_multipart(Empty::new());
        assert!(bm.body_mut().is_end_stream());
    }

    let menc = MultipartEncoder::from_random_bytes_with_policy([0x42; 30], mcfg);
    assert_eq!(menc.policy().max_parts, 9);
    assert!(!menc.boundary().is_empty());

    let ncfg = NdjsonConfig::new().with_format(NdjsonFormat::JsonSeq).with_max_record_bytes(16);
    let mut nenc = NdjsonEncoder::new(ncfg);
    assert_eq!((nenc.records_written(), nenc.format(), nenc.policy().max_record_bytes), (0, NdjsonFormat::JsonSeq, 16));
    let mut buf = [0u8; 64];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut buf);
    let n = nenc.write_record_checked(b"{\"a\":1}", &ncfg, &mut sink).unwrap();
    assert_eq!((nenc.records_written(), &buf[..n]), (1, b"\x1e{\"a\":1}\n".as_slice()));

    // TranscodePolicy builders + AcceptEncoding::identity_only + TranscodeBody::pass_through/with_codec
    let ae = AcceptEncoding::identity_only();
    assert!(ae.quality(ContentEncoding::Identity) > 0);
    assert_eq!(ae.quality(ContentEncoding::Gzip), 0);

    let pref = [ContentEncoding::Zstd, ContentEncoding::Br, ContentEncoding::Gzip, ContentEncoding::Deflate, ContentEncoding::Identity];
    let policy = TranscodePolicy::new()
        .with_allowed_client(AllowedEncodings::all())
        .with_allowed_origin(AllowedEncodings::all())
        .with_min_compress_bytes(64)
        .with_prefer_pass_through(false)
        .with_skip_incompressible_types(false)
        .with_preference(pref);
    let plan = negotiate_transcoding(ContentEncoding::Identity, Some(b"zstd, gzip"), Some(b"image/png"), Some(128), &policy).unwrap();
    let expected = if cfg!(feature = "zstd") {
        ContentEncoding::Zstd
    } else if cfg!(feature = "deflate") {
        ContentEncoding::Gzip
    } else {
        ContentEncoding::Identity
    };
    assert_eq!(plan.target, expected);

    #[cfg(feature = "alloc")]
    {
        let mut pt: TranscodeBody<_, IdentityCodec, 64> = TranscodeBody::pass_through(Full::new(b"raw-bytes".as_slice()));
        assert!(matches!(pt.next_frame().unwrap(), Some(BodyFrame::Data(TranscodeData::PassThrough(b))) if b == b"raw-bytes"));
        let mut wc: TranscodeBody<_, IdentityCodec, 64> = TranscodeBody::with_codec(Full::new(b"codec-bytes".as_slice()), IdentityCodec::new());
        assert!(matches!(wc.next_frame().unwrap(), Some(BodyFrame::Data(b)) if b.as_ref() == b"codec-bytes"));
    }
}

#[test]
fn no_std_unencoded_digest_framing_and_trailer_policy_apis() {
    use marbhttp_body::digest::{negotiate_want_unencoded_digest, negotiate_want_unencoded_digests, DigestAlgorithm, DigestHeaderKind};
    use marbhttp_body::{decide_framing, decide_response_framing, BodyError, EncodeError};
    use marbhttp_header_secure::digest::WantUnencodedDigest;

    assert_eq!(DigestHeaderKind::UnencodedDigest.header_name(), b"Unencoded-Digest");
    assert_eq!(DigestHeaderKind::UnencodedDigest.lowercase_name(), b"unencoded-digest");
    let want = WantUnencodedDigest::parse(b"sha-256=3, sha-512=9").unwrap();
    assert_eq!(negotiate_want_unencoded_digest(&want), Some(DigestAlgorithm::Sha512));
    assert_eq!(negotiate_want_unencoded_digests(&want), DigestAlgorithms::both());
    let want_zero = WantUnencodedDigest::parse(b"sha-256=0").unwrap();
    assert_eq!(negotiate_want_unencoded_digest(&want_zero), None);
    assert!(negotiate_want_unencoded_digests(&want_zero).is_empty());

    // decide_framing & decide_response_framing
    assert_eq!(decide_framing::<BodyError>(Some(10), false, Framing::NoBody), Ok(Framing::ContentLength(10)));
    assert_eq!(decide_framing::<BodyError>(None, true, Framing::NoBody), Ok(Framing::Chunked));
    assert_eq!(decide_framing::<BodyError>(Some(10), true, Framing::NoBody), Err(BodyError::FramingConflict));
    assert_eq!(decide_response_framing::<BodyError>(None, false, 204, RequestMethod::Other), Ok(Framing::NoBody));
    assert_eq!(decide_response_framing::<BodyError>(Some(10), false, 204, RequestMethod::Other), Err(BodyError::FramingConflict));
    assert_eq!(decide_response_framing::<BodyError>(Some(10), false, 200, RequestMethod::Head), Ok(Framing::NoBody));
    assert_eq!(decide_response_framing::<BodyError>(None, false, 200, RequestMethod::Other), Ok(Framing::CloseDelimited));

    // ChunkedEncoder::finish_with_trailers_with_policy + BodyEncoder::finish_with_trailers_with_policy
    let mut ce = ChunkedEncoder::with_policy(());
    let mut buf2 = [0u8; 64];
    let mut sink2 = marbhttp_header_secure::SliceSink::new(&mut buf2);
    let n2 =
        ce.finish_with_trailers_with_policy([(b"x-ok".as_slice(), b"2".as_slice())], &mut sink2, |_pol, _cnt, _tot, name, _val, _end| if name == b"x-ok" { Ok(()) } else { Err(EncodeError::InvalidTrailerName) }).unwrap();
    assert_eq!(&buf2[..n2], b"0\r\nx-ok: 2\r\n\r\n");

    let mut be = BodyEncoder::with_policy(Framing::Chunked, ());
    let mut buf3 = [0u8; 64];
    let mut sink3 = marbhttp_header_secure::SliceSink::new(&mut buf3);
    let err = be
        .finish_with_trailers_with_policy([(b"x-denied".as_slice(), b"3".as_slice())], &mut sink3, |_pol, _cnt, _tot, name, _val, _end| if name == b"x-ok" { Ok(()) } else { Err(EncodeError::InvalidTrailerName) })
        .unwrap_err();
    assert_eq!(err, EncodeError::InvalidTrailerName);
}

#[cfg(all(feature = "deflate", feature = "brotli", feature = "zstd"))]
mod alloc_coverage {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    use marbhttp_body::body::{Body, BodyFrame, Full, ReplayBody};
    use marbhttp_body::codec::{
        negotiate_transcoding, BoundedDecoder, BrotliDecoder, BrotliEncoder, BrotliSharedDictionary, CodecBody, CodecError, CompressionLevel, ContentEncoding, ContentEncodingDecoder, ContentTranscoder, DcbDecoder,
        DcbEncoder, DczDecoder, DczEncoder, DecompressionGuardConfig, DeflateEncoder, GzipDecoder, GzipEncoder, GzipHeader, StreamCodec, TranscodeBody, TranscodePolicy, ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder,
        ZstdEncoderDictionary,
    };
    use marbhttp_body::digest::{BodyDigestHasher, DigestAlgorithms, DigestHeaderKind};
    use marbhttp_body::multipart::{BodyMultipart, MultipartBodyBuilder, MultipartConfig, MultipartDecoder};

    use crate::common::codec::drain_body_data;
    use crate::common::codec::{codec_all, run_codec_chunked};

    /// Exercises `oneshot_lz77_scan_chunked` thoroughly across:
    /// 1. Exact u16 window boundary lengths (65_533..=65_538),
    /// 2. Exact u16::MAX slot value at offset 65_533 (`gen_base + rel + 1 == 65_535`),
    /// 3. Multi-chunk (> 3 * 65_534B) inputs with mixed compressible, incompressible, and rep0 matches,
    /// 4. Generational `OneshotHtab` reuse after chunked scan (`self.base = u16::MAX`) -> small inputs.
    #[test]
    fn oneshot_lz77_scan_chunked_overflow_boundaries_and_multichunk() {
        // 1. Exact boundary lengths around ONESHOT_LZ77_MAX_U16_LEN (65_534).
        let boundary_lens: &[usize] = if cfg!(debug_assertions) { &[65_533, 65_534, 65_535, 65_536] } else { &[65_533, 65_534, 65_535, 65_536, 65_537, 65_538] };
        for &len in boundary_lens {
            let mut payload = vec![0u8; len];
            let mut s = 0x9E37_79B9_7F4A_7C15u64 ^ (len as u64);
            for (i, b) in payload.iter_mut().enumerate() {
                if (i / 128) % 3 == 0 {
                    *b = b"boundary-lz77-repeat-pattern-0123456789"[i % 39];
                } else {
                    s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    *b = (s >> 56) as u8;
                }
            }
            for &level in &[CompressionLevel::Fast, CompressionLevel::Default] {
                let z_wire = codec_all(ZstdEncoder::with_level(level), &payload).unwrap();
                let z_out = codec_all(ZstdDecoder::new(), &z_wire).unwrap();
                assert_eq!(z_out, payload, "zstd boundary len={len} level={level:?}");

                let b_wire = codec_all(BrotliEncoder::with_level(level), &payload).unwrap();
                let b_out = codec_all(BrotliDecoder::new(), &b_wire).unwrap();
                assert_eq!(b_out, payload, "brotli boundary len={len} level={level:?}");
            }
        }

        // 2. Exact u16::MAX slot boundary: force a match starting at offset 65_533
        //    with at least 6 bytes remaining (`pos + 2 + 4 <= end`), so
        //    `gen_base + rel + 1 == 1 + 65_533 + 1 == 65_535 == u16::MAX`.
        let mut edge = vec![0u8; 65_544];
        let mut st = 0x1234_5678_9ABC_DEF0u64;
        for b in &mut edge {
            st = st.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (st >> 56) as u8;
        }
        let marker = b"EXACT_U16_MAX_SLOT_MATCH!";
        edge[100..100 + marker.len()].copy_from_slice(marker);
        edge[65_533..65_533 + 11].copy_from_slice(&marker[..11]);
        let z_edge = codec_all(ZstdEncoder::with_level(CompressionLevel::Default), &edge).unwrap();
        assert_eq!(codec_all(ZstdDecoder::new(), &z_edge).unwrap(), edge);
        let b_edge = codec_all(BrotliEncoder::with_level(CompressionLevel::Default), &edge).unwrap();
        assert_eq!(codec_all(BrotliDecoder::new(), &b_edge).unwrap(), edge);

        // 3. Multi-chunk payload spanning 3+ windows (200_000 bytes > 3 * 65_534) with:
        //    - repeated JSON blocks straddling 65_534 and 131_068 (exercises CHECK_REP0=true across chunks),
        //    - incompressible 32 KiB middle sections (exercises misses>>5 skip stride up to MAX_MISS_SHIFT),
        //    - exact tail remainders (0, 1, 2, 3, 5 bytes).
        let mut multi = Vec::with_capacity(200_005);
        let unit = b"{\"chunk\":true,\"seq\":\"abcdefghijklmnopqrstuvwxyz0123456789\"}\n";
        while multi.len() < 70_000 {
            multi.extend_from_slice(unit);
        }
        let mut rng = 0xCAFE_BABE_DEAD_BEEFu64;
        for _ in 0..32_768 {
            rng = rng.wrapping_mul(2862933555777941757).wrapping_add(3037000493);
            multi.push((rng >> 56) as u8);
        }
        while multi.len() < 200_000 {
            multi.extend_from_slice(unit);
        }
        let extras: &[usize] = if cfg!(debug_assertions) { &[0, 1, 3] } else { &[0, 1, 2, 3, 5] };
        for &extra in extras {
            let mut slice = multi.clone();
            slice.extend_from_slice(&b"TAIL!"[..extra]);
            let mut zenc = ZstdEncoder::with_level(CompressionLevel::Default);
            let mut wire = vec![0u8; slice.len() + 4096];
            let ep = zenc.process(&slice, &mut wire, true).unwrap();
            assert!(ep.finished && ep.consumed == slice.len());
            assert!(ep.produced < slice.len(), "multi-chunk zstd payload should compress");
            let dec = codec_all(ZstdDecoder::new(), &wire[..ep.produced]).unwrap();
            assert_eq!(dec, slice, "zstd multi-chunk extra={extra}");

            // Reuse same encoder (base == u16::MAX) on small inputs then large again.
            zenc.reset();
            let small = b"small-after-chunked-reset-1234567890-small-after-chunked-reset";
            let sp = zenc.process(small, &mut wire, true).unwrap();
            assert!(sp.finished && sp.consumed == small.len());
            assert_eq!(codec_all(ZstdDecoder::new(), &wire[..sp.produced]).unwrap(), small);

            let mut benc = BrotliEncoder::with_level(CompressionLevel::Default);
            let bwire = codec_all(benc.clone(), &slice).unwrap();
            assert!(bwire.len() < slice.len(), "multi-chunk brotli payload should compress");
            assert_eq!(codec_all(BrotliDecoder::new(), &bwire).unwrap(), slice, "brotli multi-chunk extra={extra}");
            benc.reset();
            let sbwire = codec_all(benc, small).unwrap();
            assert_eq!(codec_all(BrotliDecoder::new(), &sbwire).unwrap(), small);
        }
    }

    #[test]
    fn alloc_replay_gzip_header_codec_body_and_content_encoding_decoders() {
        let rb = ReplayBody::new(Full::new(b"replay-me".as_slice()), 1024);
        assert_eq!(rb.max_buffer_bytes(), 1024);

        // GzipHeader::builder() + GzipHeader fluent setters full metadata roundtrip
        let default_built = GzipHeader::builder().build();
        assert_eq!((default_built.mtime, default_built.os), (0, 255));
        let hdr = GzipHeader::new()
            .with_mtime(1_700_000_000)
            .with_os(3)
            .with_extra(vec![0x41, 0x42, 0x02, 0x00, 0xDE, 0xAD])
            .with_filename(b"report.txt".to_vec())
            .with_comment(b"generated".to_vec())
            .with_xfl(2)
            .with_fhcrc(true);
        let mut gz_enc = GzipEncoder::with_header(CompressionLevel::Fast, hdr);
        let wire = run_codec_chunked(&mut gz_enc, b"gzip-header-builder-payload", 7, 11).unwrap();
        let mut gz_dec = GzipDecoder::new();
        let plain = run_codec_chunked(&mut gz_dec, &wire, 5, 9).unwrap();
        assert_eq!(plain, b"gzip-header-builder-payload");
        let parsed = gz_dec.header().unwrap();
        assert_eq!(parsed.mtime, 1_700_000_000);
        assert_eq!(parsed.os, 3);
        assert_eq!(parsed.extra.as_deref(), Some(&[0x41, 0x42, 0x02, 0x00, 0xDE, 0xAD][..]));
        assert_eq!(parsed.filename.as_deref(), Some(b"report.txt".as_slice()));
        assert_eq!(parsed.comment.as_deref(), Some(b"generated".as_slice()));
        assert_eq!(parsed.xfl, 2);
        assert!(parsed.fhcrc);

        // CodecBody::set_sync_flush + codec()
        let mut cbody: CodecBody<_, _, 1024> = CodecBody::new(Full::new(b"sync-flush-body".as_slice()), DeflateEncoder::with_level(CompressionLevel::Fast));
        cbody.set_sync_flush(true);
        assert!(!cbody.codec().is_finished());
        let compressed = drain_body_data(cbody).unwrap();
        assert!(!compressed.is_empty());

        // ContentEncodingDecoder::from_header_with_max_depth / guarded_with_max_zstd_window
        assert_eq!(ContentEncodingDecoder::from_header_with_max_depth(b"gzip, deflate", 1).unwrap_err(), CodecError::EncodingDepthExceeded);
        let mut dec_depth = ContentEncodingDecoder::from_header_with_max_depth(b"gzip", 2).unwrap();
        let gz_bytes = codec_all(GzipEncoder::with_level(CompressionLevel::Fast), b"depth-ok").unwrap();
        assert_eq!(run_codec_chunked(&mut dec_depth, &gz_bytes, 4, 8).unwrap(), b"depth-ok");

        let guard = DecompressionGuardConfig::new().with_max_output_bytes(64);
        let mut dec_zwin = ContentEncodingDecoder::from_header_guarded_with_max_zstd_window(b"zstd", 2, guard, 128 * 1024).unwrap();
        let z_bytes = codec_all(ZstdEncoder::with_level(CompressionLevel::Fast), b"zwin-ok").unwrap();
        assert_eq!(run_codec_chunked(&mut dec_zwin, &z_bytes, 5, 8).unwrap(), b"zwin-ok");

        // DcbDecoder::with_decoder, DczEncoder/DczDecoder::from_dictionary_and_sha256, Zstd dict max_size, ZstdEncoder::checksum
        let dict_bytes = b"shared-dictionary-content-for-dcb-and-dcz-compression-tests-0123456789";
        let dict_sha = marbhttp_body::digest::Sha256::digest(dict_bytes);
        let bdict = BrotliSharedDictionary::new(dict_bytes).unwrap();
        let dcb_wire = codec_all(DcbEncoder::with_level(bdict.clone(), CompressionLevel::Fast), b"shared-dictionary-content payload").unwrap();
        let dcb_out = codec_all(DcbDecoder::with_decoder(bdict, BrotliDecoder::new()), &dcb_wire).unwrap();
        assert_eq!(dcb_out, b"shared-dictionary-content payload");

        assert_eq!(ZstdEncoderDictionary::from_raw_with_max_size(dict_bytes, 8).unwrap_err(), CodecError::DecompressedTooLarge);
        assert_eq!(ZstdDecoderDictionary::from_raw_with_max_size(dict_bytes, 8).unwrap_err(), CodecError::DecompressedTooLarge);
        assert_eq!(ZstdEncoderDictionary::from_formatted_with_max_size(&[0x37, 0xA4, 0x30, 0xEC, 1, 2], 4).unwrap_err(), CodecError::DecompressedTooLarge);
        assert_eq!(ZstdDecoderDictionary::from_formatted_with_max_size(&[0x37, 0xA4, 0x30, 0xEC, 1, 2], 4).unwrap_err(), CodecError::DecompressedTooLarge);

        let z_enc_dict = ZstdEncoderDictionary::from_raw_with_max_size(dict_bytes, 1024).unwrap();
        let z_dec_dict = ZstdDecoderDictionary::from_raw_with_max_size(dict_bytes, 1024).unwrap();
        let dcz_wire = codec_all(DczEncoder::from_dictionary_and_sha256(z_enc_dict, dict_sha, CompressionLevel::Fast), b"shared-dictionary-content zstd").unwrap();
        let dcz_out = codec_all(DczDecoder::from_dictionary_and_sha256(z_dec_dict, dict_sha, 1024 * 1024), &dcz_wire).unwrap();
        assert_eq!(dcz_out, b"shared-dictionary-content zstd");

        let zchk = ZstdEncoder::with_level(CompressionLevel::Fast).with_checksum(true);
        assert!(zchk.checksum());

        // ComputedDigests::to_trailer_pair
        let mut ds = BodyDigestHasher::new(DigestAlgorithms::sha256());
        ds.update(b"trailer-body");
        let (tname, tval) = ds.finalize().to_trailer_pair(DigestHeaderKind::ReprDigest).unwrap();
        assert_eq!(tname, b"Repr-Digest");
        assert!(tval.starts_with(b"sha-256=:"));
    }

    #[test]
    fn alloc_multipart_builder_variants_text_bounded_and_transcoder_variants() {
        let cfg = MultipartConfig::new().with_max_parts(8);
        let b1: MultipartBodyBuilder<core::convert::Infallible> = MultipartBodyBuilder::byteranges_from_random_bytes([0x11; 30]);
        assert!(b1.content_type().starts_with("multipart/byteranges; boundary="));

        let b4: MultipartBodyBuilder<core::convert::Infallible, _> = MultipartBodyBuilder::from_random_bytes_with_policy([0x33; 30], cfg);
        assert_eq!(b4.policy().max_parts, 8);

        let b5: MultipartBodyBuilder<core::convert::Infallible, _> = MultipartBodyBuilder::byteranges_with_policy(b"br-pol", 70, cfg).unwrap();
        assert_eq!(b5.boundary(), b"br-pol");

        let b6: MultipartBodyBuilder<core::convert::Infallible, _> = MultipartBodyBuilder::byteranges_from_random_bytes_with_policy([0x44; 30], cfg);
        assert_eq!(b6.policy().max_parts, 8);

        // stream_part_utf8 & stream_part_utf8_with_headers + BodyMultipartField::text_bounded
        let built = MultipartBodyBuilder::<core::convert::Infallible>::new(b"utf8-bnd")
            .unwrap()
            .stream_part_utf8(b"doc", Some("café.txt"), Some(b"text/plain"), Full::new(b"hello utf8"))
            .unwrap()
            .stream_part_utf8_with_headers(b"note", Some("naïve.md"), Some(b"text/markdown"), [(b"X-Tag".as_slice(), b"v1".as_slice())], Full::new(b"0123456789"))
            .unwrap()
            .build()
            .unwrap();
        let wire = drain_body_data(built).unwrap();

        let dec = MultipartDecoder::new(b"utf8-bnd", cfg).unwrap();
        let mut mp: BodyMultipart<_, _, 128> = dec.into_body_multipart(Full::new(wire.as_slice()));
        let mut f1 = mp.next_field().unwrap().unwrap();
        assert_eq!(f1.text_bounded(64).unwrap(), "hello utf8");
        let mut f2 = mp.next_field().unwrap().unwrap();
        assert_eq!(f2.text_bounded(4), Err(marbhttp_body::multipart::BodyMultipartError::Multipart(marbhttp_body::multipart::MultipartError::PartBodyTooLarge)));

        // ContentTranscoder::{from_plan_with_guard, from_guarded_decoder, origin, target} + TranscodeBody::from_plan_with_guard
        let plain = b"transcode-guard-payload-repeated-repeated-repeated-repeated-repeated".repeat(4);
        let gz = codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &plain).unwrap();
        let plan = negotiate_transcoding(ContentEncoding::Gzip, Some(b"zstd"), Some(b"text/plain"), Some(plain.len() as u64), &TranscodePolicy::new()).unwrap();
        let guard = DecompressionGuardConfig::new().with_max_output_bytes(4096);

        let mut tc = ContentTranscoder::from_plan_with_guard(&plan, CompressionLevel::Fast, guard).unwrap();
        assert_eq!((tc.origin(), tc.target()), (ContentEncoding::Gzip, ContentEncoding::Zstd));
        let z_out = run_codec_chunked(&mut tc, &gz, 13, 29).unwrap();
        assert_eq!(codec_all(ZstdDecoder::new(), &z_out).unwrap(), plain);

        let inner_dec = BoundedDecoder::new(ContentEncodingDecoder::from_header(b"gzip").unwrap(), guard);
        let mut tc2 = ContentTranscoder::from_guarded_decoder(ContentEncoding::Gzip, inner_dec, ContentEncoding::Br, CompressionLevel::Fast);
        assert_eq!((tc2.origin(), tc2.target()), (ContentEncoding::Gzip, ContentEncoding::Br));
        let br_out = run_codec_chunked(&mut tc2, &gz, 11, 23).unwrap();
        assert_eq!(codec_all(BrotliDecoder::new(), &br_out).unwrap(), plain);

        let mut tb = TranscodeBody::from_plan_with_guard(Full::new(gz.as_slice()), &plan, CompressionLevel::Fast, guard).unwrap();
        let mut tb_bytes = Vec::new();
        while let Some(frame) = tb.next_frame().unwrap() {
            if let BodyFrame::Data(d) = frame {
                tb_bytes.extend_from_slice(&d);
            }
        }
        assert_eq!(codec_all(ZstdDecoder::new(), &tb_bytes).unwrap(), plain);
    }

    #[test]
    fn alloc_fallible_codec_and_transcode_bodies_unencoded_digest_and_outer_guarded() {
        use marbhttp_body::codec::{AllowedEncodings, CodecBodyError, FallibleCodecBody, FallibleTranscodeBody};
        use marbhttp_body::digest::DigestBody;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct CustomErr(u8);
        impl core::fmt::Display for CustomErr {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "custom-err-{}", self.0)
            }
        }
        impl core::error::Error for CustomErr {}

        struct FailBody {
            data: Option<&'static [u8]>,
            err: Option<CustomErr>,
        }
        impl Body for FailBody {
            type Data = &'static [u8];
            type Trailers = ();
            type Error = CustomErr;
            fn next_frame(&mut self) -> Result<Option<BodyFrame<Self::Data, Self::Trailers>>, Self::Error> {
                if let Some(d) = self.data.take() {
                    return Ok(Some(BodyFrame::Data(d)));
                }
                if let Some(e) = self.err.take() {
                    return Err(e);
                }
                Ok(None)
            }
            fn is_end_stream(&self) -> bool {
                self.data.is_none() && self.err.is_none()
            }
        }

        // 1. CodecBodyError accessors + Display + Error::source.
        let inner_e: CodecBodyError<CustomErr> = CodecBodyError::Inner(CustomErr(7));
        assert!(inner_e.is_inner() && !inner_e.is_codec());
        assert_eq!(inner_e.inner_err(), Some(&CustomErr(7)));
        assert_eq!(inner_e.codec_err(), None);
        assert_eq!(inner_e.into_inner_err(), Some(CustomErr(7)));
        assert_eq!(inner_e.into_codec_err(), None);
        assert!(core::error::Error::source(&inner_e).is_some());

        let codec_e: CodecBodyError<CustomErr> = CodecBodyError::Codec(CodecError::InvalidData);
        assert!(codec_e.is_codec() && !codec_e.is_inner());
        assert_eq!(codec_e.inner_err(), None);
        assert_eq!(codec_e.codec_err(), Some(CodecError::InvalidData));
        assert_eq!(codec_e.into_inner_err(), None);
        assert_eq!(codec_e.into_codec_err(), Some(CodecError::InvalidData));
        assert!(core::error::Error::source(&codec_e).is_some());

        // 2. CodecBody::{into_fallible, next_frame_fallible, next_frame_into_fallible}
        let mut fcb: FallibleCodecBody<_, _, 64> = CodecBody::new(FailBody { data: Some(b"ok"), err: Some(CustomErr(3)) }, marbhttp_body::codec::IdentityCodec::new()).into_fallible();
        assert!(!fcb.is_end_stream());
        assert!(matches!(fcb.next_frame().unwrap(), Some(BodyFrame::Data(v)) if v == b"ok"));
        assert_eq!(fcb.next_frame(), Err(CodecBodyError::Inner(CustomErr(3))));

        let mut cb_into: CodecBody<_, _, 64> = CodecBody::new(FailBody { data: Some(b"not-a-gzip-hdr"), err: None }, GzipDecoder::new());
        let mut scratch = Vec::new();
        assert_eq!(cb_into.next_frame_into_fallible(&mut scratch), Err(CodecBodyError::Codec(CodecError::InvalidData)));

        // 3. TranscodeBody::{into_fallible, next_frame_fallible} in PassThrough and Coded modes.
        let mut ftb_pt: FallibleTranscodeBody<_, marbhttp_body::codec::IdentityCodec, 64> = TranscodeBody::pass_through(FailBody { data: Some(b"pt"), err: Some(CustomErr(9)) }).into_fallible();
        assert!(matches!(ftb_pt.next_frame().unwrap(), Some(BodyFrame::Data(d)) if d.as_ref() == b"pt"));
        assert_eq!(ftb_pt.next_frame(), Err(CodecBodyError::Inner(CustomErr(9))));

        let mut tb_coded: TranscodeBody<_, _, 64> = TranscodeBody::with_codec(FailBody { data: Some(b"not-a-gzip-hdr"), err: None }, GzipDecoder::new());
        assert_eq!(tb_coded.next_frame_fallible(), Err(CodecBodyError::Codec(CodecError::InvalidData)));

        // 4. DigestBody::{unencoded_digest, sha256_unencoded_digest, sha512_unencoded_digest}
        for mut db in [
            DigestBody::unencoded_digest(Full::new(b"unenc".as_slice()), DigestAlgorithms::both()),
            DigestBody::sha256_unencoded_digest(Full::new(b"unenc".as_slice())),
            DigestBody::sha512_unencoded_digest(Full::new(b"unenc".as_slice())),
        ] {
            assert!(matches!(db.next_frame().unwrap(), Some(BodyFrame::Data(b)) if b == b"unenc"));
            assert!(matches!(db.next_frame().unwrap(), Some(BodyFrame::Trailers(_))));
            assert!(db.next_frame().unwrap().is_none());
        }

        // 5. ContentEncodingDecoder::{from_encoding_outer_guarded_with_policy, from_header_outer_guarded_with_policy}
        let plain = b"outer-guarded-decoder-payload-0123456789".repeat(8);
        let gz = codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &plain).unwrap();
        let guard = DecompressionGuardConfig::new().with_max_output_bytes(4096);
        let mut d1 = ContentEncodingDecoder::from_encoding_outer_guarded_with_policy(ContentEncoding::Gzip, 2, guard, AllowedEncodings::all(), 4096, 1 << 20, 1 << 20).unwrap();
        assert_eq!(run_codec_chunked(&mut d1, &gz, 19, 31).unwrap(), plain);
        assert_eq!(
            ContentEncodingDecoder::from_encoding_outer_guarded_with_policy(ContentEncoding::Gzip, 2, guard, AllowedEncodings::all().with_gzip(false), 4096, 1 << 20, 1 << 20).unwrap_err(),
            CodecError::UnsupportedEncoding
        );
        assert_eq!(ContentEncodingDecoder::from_encoding_outer_guarded_with_policy(ContentEncoding::Gzip, 0, guard, AllowedEncodings::all(), 4096, 1 << 20, 1 << 20).unwrap_err(), CodecError::EncodingDepthExceeded);
        let mut d2 = ContentEncodingDecoder::from_header_outer_guarded_with_policy(b"gzip", 2, guard, AllowedEncodings::all(), 4096, 1 << 20, 1 << 20).unwrap();
        assert_eq!(run_codec_chunked(&mut d2, &gz, 17, 29).unwrap(), plain);
        let gz2 = codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &gz).unwrap();
        let tiny_guard = DecompressionGuardConfig::new().with_max_output_bytes(16);
        let mut d3 = ContentEncodingDecoder::from_header_outer_guarded_with_policy(b"gzip, gzip", 2, tiny_guard, AllowedEncodings::all(), 4096, 1 << 20, 1 << 20).unwrap();
        assert_eq!(run_codec_chunked(&mut d3, &gz2, 17, 29).unwrap_err(), CodecError::DecompressedTooLarge);
    }
}

#[cfg(feature = "std")]
mod std_coverage {
    use std::io::Write;
    #[cfg(feature = "deflate")]
    use std::io::{Cursor, Read};

    #[cfg(feature = "deflate")]
    use marbhttp_body::codec::{CodecReader, CodecWriter, CompressionLevel, GzipDecoder, GzipEncoder, StreamCodec};
    use marbhttp_body::multipart::{MultipartBodyBuilder, MultipartConfig, MultipartEncoder};
    use marbhttp_body::ndjson::{NdjsonConfig, NdjsonEncoder, NdjsonWriter};

    #[test]
    fn std_codec_reader_writer_multipart_random_and_ndjson_writer() {
        #[cfg(feature = "deflate")]
        {
            let mut w: CodecWriter<_, _, 1024> = CodecWriter::new(Vec::new(), GzipEncoder::with_level(CompressionLevel::Fast));
            assert!(!w.codec().is_finished());
            assert!(!w.codec_mut().is_finished());
            w.write_all(b"std-codec-reader-writer-roundtrip").unwrap();
            let compressed = w.finish().unwrap();

            let mut r: CodecReader<_, _, 1024> = CodecReader::new(Cursor::new(compressed), GzipDecoder::new());
            assert!(!r.codec().is_finished());
            assert!(!r.codec_mut().is_finished());
            let mut out = Vec::new();
            r.read_to_end(&mut out).unwrap();
            assert_eq!(out, b"std-codec-reader-writer-roundtrip");
        }

        let cfg = MultipartConfig::new().with_max_parts(6);
        let menc = MultipartEncoder::with_random_boundary_and_policy(cfg);
        assert_eq!(menc.policy().max_parts, 6);

        let b1: MultipartBodyBuilder<core::convert::Infallible> = MultipartBodyBuilder::byteranges_with_random_boundary();
        assert!(b1.content_type().starts_with("multipart/byteranges; boundary="));
        let b3: MultipartBodyBuilder<core::convert::Infallible, _> = MultipartBodyBuilder::with_random_boundary_and_policy(cfg);
        assert_eq!(b3.policy().max_parts, 6);
        let b4: MultipartBodyBuilder<core::convert::Infallible, _> = MultipartBodyBuilder::byteranges_with_random_boundary_and_policy(cfg);
        assert_eq!(b4.policy().max_parts, 6);

        let mut nw = NdjsonWriter::new(Vec::new(), NdjsonEncoder::new(NdjsonConfig::new()));
        assert_eq!(nw.records_written(), 0);
        nw.write_record(b"{\"id\":1}").unwrap();
        nw.write_record(b"{\"id\":2}").unwrap();
        assert_eq!(nw.write_records_vectored(&[]).unwrap(), 0);
        let n_vec = nw.write_records_vectored(&[b"{\"id\":3}".as_slice(), b"{\"id\":4}".as_slice()]).unwrap();
        assert_eq!(n_vec, b"{\"id\":3}\n{\"id\":4}\n".len());
        assert_eq!(nw.records_written(), 4);
        assert_eq!(nw.into_inner(), b"{\"id\":1}\n{\"id\":2}\n{\"id\":3}\n{\"id\":4}\n");

        let mut jseq = NdjsonWriter::new(Vec::new(), NdjsonEncoder::new(NdjsonConfig::json_seq()));
        let n_jseq = jseq.write_records_vectored(&[b"{\"a\":1}".as_slice(), b"{\"b\":2}".as_slice()]).unwrap();
        assert_eq!(n_jseq, b"\x1e{\"a\":1}\n\x1e{\"b\":2}\n".len());
        assert_eq!(jseq.into_inner(), b"\x1e{\"a\":1}\n\x1e{\"b\":2}\n");
    }

    #[test]
    fn body_writer_chunked_vectored_short_writes_and_eintr() {
        struct ShortVectoredWriter {
            out: Vec<u8>,
            step: usize,
        }
        impl Write for ShortVectoredWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.step += 1;
                if self.step.is_multiple_of(3) {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                let take = buf.len().min(7);
                self.out.extend_from_slice(&buf[..take]);
                Ok(take)
            }
            fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
                self.step += 1;
                if self.step.is_multiple_of(3) {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                let mut rem = 11usize;
                let mut written = 0usize;
                for b in bufs {
                    if rem == 0 {
                        break;
                    }
                    let take = b.len().min(rem);
                    self.out.extend_from_slice(&b[..take]);
                    written += take;
                    rem -= take;
                }
                Ok(written)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let payload = vec![b'x'; 600];
        let mut bw = marbhttp_body::io::BodyWriter::new(ShortVectoredWriter { out: Vec::new(), step: 0 }, marbhttp_body::BodyEncoder::new(marbhttp_body::Framing::Chunked));
        bw.write_all(&payload).unwrap();
        let inner = bw.finish().unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"258\r\n");
        expected.extend_from_slice(&payload);
        expected.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(inner.out, expected);
    }
}

#[test]
fn limited_error_from_and_source() {
    use core::error::Error;
    use marbhttp_body::body::{LengthLimitError, LimitedError};

    let lim = LengthLimitError { limit: 42 };
    let err: LimitedError<core::convert::Infallible> = lim.into();
    assert_eq!(err, LimitedError::LimitExceeded(lim));
    assert!(err.source().is_some());
    assert!(err.to_string().contains("42"));
}

#[cfg(feature = "alloc")]
#[test]
fn body_multipart_error_is_copy() {
    use core::error::Error;
    use marbhttp_body::multipart::{BodyMultipartError, MultipartError};

    let err: BodyMultipartError<core::convert::Infallible> = MultipartError::MalformedDelimiter.into();
    let copied = err;
    assert_eq!(err, copied);
    assert!(copied.source().is_some());
}

#[test]
fn accept_encoding_explicit_and_wildcard_quality_and_constants() {
    use marbhttp_body::codec::{AcceptEncoding, ContentEncoding, DEFAULT_MAX_GZIP_HEADER_BYTES, DEFAULT_MIN_COMPRESS_BYTES};

    assert_eq!(DEFAULT_MAX_GZIP_HEADER_BYTES, 64 * 1024);
    assert_eq!(DEFAULT_MIN_COMPRESS_BYTES, 1024);
    #[cfg(feature = "brotli")]
    assert_eq!(marbhttp_body::codec::DEFAULT_MAX_BROTLI_DICT_BYTES, 16 * 1024 * 1024);

    let ae = AcceptEncoding::parse(b"br;q=0.9, gzip;q=0.5, *;q=0.1").unwrap();
    assert_eq!(ae.explicit_quality(ContentEncoding::Br), Some(900));
    assert_eq!(ae.explicit_quality(ContentEncoding::Gzip), Some(500));
    assert_eq!(ae.explicit_quality(ContentEncoding::Zstd), None);
    assert_eq!(ae.wildcard_quality(), Some(100));
    assert_eq!(ae.quality(ContentEncoding::Zstd), 100);

    let id_only = AcceptEncoding::identity_only();
    assert_eq!(id_only.explicit_quality(ContentEncoding::Identity), Some(1000));
    assert_eq!(id_only.wildcard_quality(), None);
}

#[cfg(feature = "alloc")]
#[test]
fn alloc_transcode_levels_and_multipart_policy_config_builders() {
    use marbhttp_body::codec::{CompressionLevel, ContentEncoding, TranscodeLevels};
    use marbhttp_body::multipart::{MultipartBodyBuilder, MultipartEncodePolicy, MultipartError, MultipartPolicyConfig};

    let dflt = TranscodeLevels::default();
    assert_eq!(dflt, TranscodeLevels::new());
    assert_eq!(dflt.level_for(ContentEncoding::Gzip), CompressionLevel::Default);
    assert_eq!(dflt.level_for(ContentEncoding::Identity), CompressionLevel::None);

    let uni = TranscodeLevels::uniform(CompressionLevel::Fast);
    assert_eq!(uni.level_for(ContentEncoding::Gzip), CompressionLevel::Fast);
    assert_eq!(uni.level_for(ContentEncoding::Deflate), CompressionLevel::Fast);
    assert_eq!(uni.level_for(ContentEncoding::Br), CompressionLevel::Fast);
    assert_eq!(uni.level_for(ContentEncoding::Zstd), CompressionLevel::Fast);

    let custom = TranscodeLevels::new().with_gzip(CompressionLevel::Level(2)).with_deflate(CompressionLevel::Level(3)).with_br(CompressionLevel::Level(4)).with_zstd(CompressionLevel::Best);
    assert_eq!(custom.level_for(ContentEncoding::Gzip), CompressionLevel::Level(2));
    assert_eq!(custom.level_for(ContentEncoding::Deflate), CompressionLevel::Level(3));
    assert_eq!(custom.level_for(ContentEncoding::Br), CompressionLevel::Level(4));
    assert_eq!(custom.level_for(ContentEncoding::Zstd), CompressionLevel::Best);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TestMpCfg {
        max_bnd: usize,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TestMpPolicy(TestMpCfg);
    impl MultipartEncodePolicy for TestMpPolicy {
        type PartBudget = ();
        type BodyBudget = ();
        fn begin_part(&self, _overhead: u64) -> Result<(), MultipartError> {
            Ok(())
        }
        fn check_header(&self, _part: &mut (), _name: &[u8], _line_len: usize, _has_us: Option<bool>, _synthetic: bool) -> Result<(), MultipartError> {
            Ok(())
        }
        fn check_body(&self, _len: u64) -> Result<(), MultipartError> {
            Ok(())
        }
    }
    impl MultipartPolicyConfig for TestMpPolicy {
        type Config = TestMpCfg;
        fn from_config(config: Self::Config, _track_parts: bool) -> Self {
            Self(config)
        }
        fn max_boundary_len(config: Self::Config) -> usize {
            config.max_bnd
        }
        fn config(&self) -> Self::Config {
            self.0
        }
    }

    let ok_cfg = TestMpCfg { max_bnd: 70 };
    let b_rand = MultipartBodyBuilder::<core::convert::Infallible, TestMpPolicy>::from_random_bytes_with_config([0x5A; 30], ok_cfg).unwrap();
    assert_eq!(b_rand.config(), ok_cfg);
    assert_eq!(b_rand.boundary().len(), 60);

    let b_br = MultipartBodyBuilder::<core::convert::Infallible, TestMpPolicy>::byteranges_with_config(b"cfg-br", ok_cfg).unwrap();
    assert_eq!((b_br.boundary(), b_br.config()), (b"cfg-br".as_slice(), ok_cfg));

    let tight_cfg = TestMpCfg { max_bnd: 32 };
    assert_eq!(MultipartBodyBuilder::<core::convert::Infallible, TestMpPolicy>::from_random_bytes_with_config([0x5A; 30], tight_cfg).unwrap_err(), MultipartError::InvalidBoundary);
    #[cfg(feature = "std")]
    {
        let b_std = MultipartBodyBuilder::<core::convert::Infallible, TestMpPolicy>::with_random_boundary_and_config(ok_cfg).unwrap();
        assert_eq!((b_std.boundary().len(), b_std.config()), (60, ok_cfg));
        assert_eq!(MultipartBodyBuilder::<core::convert::Infallible, TestMpPolicy>::with_random_boundary_and_config(tight_cfg).unwrap_err(), MultipartError::InvalidBoundary);
    }
}

#[cfg(all(feature = "deflate", feature = "zstd"))]
#[test]
fn alloc_transcoder_and_body_from_plan_with_levels_and_guard() {
    use alloc::vec::Vec;
    use marbhttp_body::body::{Body, BodyFrame, Full};
    use marbhttp_body::codec::{
        negotiate_transcoding, CodecError, CompressionLevel, ContentEncoding, ContentTranscoder, DecompressionGuardConfig, GzipEncoder, TranscodeBody, TranscodeLevels, TranscodePolicy, ZstdDecoder,
    };

    let plain = b"transcode-with-levels-payload-0123456789-".repeat(8);
    let gz = crate::common::codec::codec_all(GzipEncoder::with_level(CompressionLevel::Fast), &plain).unwrap();
    let plan = negotiate_transcoding(ContentEncoding::Gzip, Some(b"zstd"), Some(b"text/plain"), Some(plain.len() as u64), &TranscodePolicy::new()).unwrap();
    let levels = TranscodeLevels::new().with_gzip(CompressionLevel::Fast).with_zstd(CompressionLevel::Fast);

    let mut tc = ContentTranscoder::from_plan_with_levels(&plan, levels).unwrap();
    let z1 = crate::common::codec::run_codec_chunked(&mut tc, &gz, 19, 31).unwrap();
    assert_eq!(crate::common::codec::codec_all(ZstdDecoder::new(), &z1).unwrap(), plain);

    let guard = DecompressionGuardConfig::new().with_max_output_bytes(4096);
    let mut tc_g = ContentTranscoder::from_plan_with_levels_and_guard(&plan, levels, guard).unwrap();
    let z2 = crate::common::codec::run_codec_chunked(&mut tc_g, &gz, 19, 31).unwrap();
    assert_eq!(crate::common::codec::codec_all(ZstdDecoder::new(), &z2).unwrap(), plain);

    let mut tb = TranscodeBody::from_plan_with_levels(Full::new(gz.as_slice()), &plan, levels).unwrap();
    let mut z3 = Vec::new();
    while let Some(frame) = tb.next_frame().unwrap() {
        if let BodyFrame::Data(d) = frame {
            z3.extend_from_slice(&d);
        }
    }
    assert_eq!(crate::common::codec::codec_all(ZstdDecoder::new(), &z3).unwrap(), plain);

    let tight = DecompressionGuardConfig::new().with_max_output_bytes(16);
    let mut tb_tight = TranscodeBody::from_plan_with_levels_and_guard(Full::new(gz.as_slice()), &plan, levels, tight).unwrap();
    assert_eq!(tb_tight.next_frame(), Err(CodecError::DecompressedTooLarge));
}

#[cfg(all(feature = "alloc", not(feature = "deflate")))]
#[test]
fn disabled_deflate_codec_guards_return_unsupported_encoding() {
    use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, ContentEncodingDecoder, ContentEncodingEncoder, ContentTranscoder, StreamCodec};

    let mut out = [0u8; 32];
    for (hdr, enc) in [(b"gzip".as_slice(), ContentEncoding::Gzip), (b"deflate".as_slice(), ContentEncoding::Deflate)] {
        assert!(!enc.is_supported());
        assert_eq!(ContentEncodingDecoder::from_header(hdr).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(ContentEncodingDecoder::try_from_encoding(enc).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(ContentEncodingEncoder::from_token(hdr).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(ContentEncodingEncoder::try_new(enc).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(ContentTranscoder::from_encodings(ContentEncoding::Identity, enc, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
        assert_eq!(ContentTranscoder::from_encodings(enc, ContentEncoding::Identity, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);

        let mut dec_t = ContentEncodingDecoder::from_encoding(enc);
        assert!(!dec_t.is_finished());
        assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
        dec_t.reset();
        assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

        let mut enc_c = ContentEncodingEncoder::new(enc);
        assert!(!enc_c.is_finished());
        assert_eq!(enc_c.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
        enc_c.reset();
        assert_eq!(enc_c.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
    }
}

#[cfg(all(feature = "alloc", not(feature = "brotli")))]
#[test]
fn disabled_brotli_codec_guards_return_unsupported_encoding() {
    use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, ContentEncodingDecoder, ContentEncodingEncoder, ContentTranscoder, StreamCodec};

    let mut out = [0u8; 32];
    assert!(!ContentEncoding::Br.is_supported());
    assert_eq!(ContentEncodingDecoder::from_header(b"br").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentEncodingDecoder::try_from_encoding(ContentEncoding::Br).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentEncodingEncoder::from_token(b"br").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentEncodingEncoder::try_new(ContentEncoding::Br).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentTranscoder::from_encodings(ContentEncoding::Identity, ContentEncoding::Br, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentTranscoder::from_encodings(ContentEncoding::Br, ContentEncoding::Identity, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);

    let mut dec_t = ContentEncodingDecoder::from_encoding(ContentEncoding::Br);
    assert!(!dec_t.is_finished());
    assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
    dec_t.reset();
    assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

    let mut enc_c = ContentEncodingEncoder::new(ContentEncoding::Br);
    assert!(!enc_c.is_finished());
    assert_eq!(enc_c.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
}

#[cfg(all(feature = "alloc", not(feature = "zstd")))]
#[test]
fn disabled_zstd_codec_guards_return_unsupported_encoding() {
    use marbhttp_body::codec::{CodecError, CompressionLevel, ContentEncoding, ContentEncodingDecoder, ContentEncodingEncoder, ContentTranscoder, StreamCodec};

    let mut out = [0u8; 32];
    assert!(!ContentEncoding::Zstd.is_supported());
    assert_eq!(ContentEncodingDecoder::from_header(b"zstd").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentEncodingDecoder::try_from_encoding(ContentEncoding::Zstd).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentEncodingEncoder::from_token(b"zstd").unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentEncodingEncoder::try_new(ContentEncoding::Zstd).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentTranscoder::from_encodings(ContentEncoding::Identity, ContentEncoding::Zstd, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);
    assert_eq!(ContentTranscoder::from_encodings(ContentEncoding::Zstd, ContentEncoding::Identity, CompressionLevel::Fast).unwrap_err(), CodecError::UnsupportedEncoding);

    let mut dec_t = ContentEncodingDecoder::from_encoding(ContentEncoding::Zstd);
    assert!(!dec_t.is_finished());
    assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
    dec_t.reset();
    assert_eq!(dec_t.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));

    let mut enc_c = ContentEncodingEncoder::new(ContentEncoding::Zstd);
    assert!(!enc_c.is_finished());
    assert_eq!(enc_c.process(b"payload", &mut out, true), Err(CodecError::UnsupportedEncoding));
}
