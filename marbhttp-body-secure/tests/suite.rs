use marbhttp_body_secure::*;
use marbhttp_header_secure::{SecureMetadata as SM, SecureOutcome as SO, SecureResponseOutcome as SRO, Span};
use {RequestMethod as M, SecureBodyConfig as C, SecureBodyError as E, SecureFraming as F};

marbhttp_body::_body_test_harness! {
    C, E, F, SecureClDecoder, SecureCloseDelimitedDecoder, SecureChunkedDecoder, SecureInPlaceChunkedDecoder,
    SecureBodyDecoder, SecureTrailerIter, decode_secure_cl, decode_secure_chunked_with,
    decode_secure_chunked_with_trailers, decode_secure_chunked_in_place
}

macro_rules! mk {
    (@req $cl:expr, $ch:expr) => { SO::_from_meta(0, Span::default(), Span::default(), 1, 0, SM::_new($cl, $ch, None, None, false, Default::default())) };
    (@resp $code:expr, $cl:expr, $ch:expr) => { SRO::_from_meta(32, 1, $code, Span { off: 13, len: 2 }, 1, SM::_new($cl, $ch, None, None, false, Default::default())) };
    (@rf $($code:expr, $cl:expr, $ch:expr, $m:ident => $e:expr);*) => { $(assert_eq!((framing_from_secure_response($cl, $ch, $code, M::$m), framing_from_secure_response_outcome(&mk!(@resp $code, $cl, $ch), M::$m)), ($e, $e));)* };
}

#[test]
fn policy_precedence_cwe444_swar_and_trailer_iter() {
    let (c, len, ns, lim) = (C::default(), C::new().with_strict_no_underscores(false), C::new().with_strict_crlf(false), C::new().with_max_trailer_line(8).with_max_trailers(2));
    marbhttp_body::_body_test_harness!(@all all_err, E;
        b"0\r\nContent-Length: 5\r\n\r\n", c => TrailerFramingHeader; b"0\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n", c => TrailerFramingHeader; b"0\r\nhOsT: evil\r\n\r\n", c => TrailerFramingHeader;
        b"0\r\nContent_Length: 5\r\n\r\n", c => TrailerFramingHeader; b"0\r\nContent_Length: 5\r\n\r\n", len => TrailerFramingHeader; b"0\r\nH_o_s_t: evil\r\n\r\n", len => TrailerFramingHeader;
        b"0\r\nX_Custom: v\r\n\r\n", c => TrailerUnderscore; b"0\r\nBad;Name: v\r\n\r\n", c => TrailerMalformedName; b"0\r\n X-Fold: v\r\n\r\n", c => TrailerMalformedName;
        b"0\r\nX-T: a\x01b\r\n\r\n", c => TrailerMalformedValue; b"0\r\nX-T: a\x7fb\r\n\r\n", c => TrailerMalformedValue; b"0\r\nnocolon\r\n\r\n", c => MalformedTrailer;
        b"0\r\n:empty\r\n\r\n", c => MalformedTrailer; b"0\r\nX-T: 1234\r\n\r\n", lim => MalformedTrailer; b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", lim => MalformedTrailer;
        b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", c => MalformedChunkExtension; b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", C::new().with_max_body(4) => BodyTooLarge; b"0\r\nBad;Name: val", c => Incomplete;
    );
    assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &len, |_| {}).is_ok() && decode_secure_chunked_with(b"0\r\nX-V: ok\t\x80\xff\r\n\r\n", &c, |_| {}).is_ok());
    (1..=20).for_each(|n| (0..=24).for_each(|v| assert!(validate_trailers(&[vec![b'X'; n].as_slice(), b":", &vec![b'v'; v], b"\r\n"].concat(), &c).is_ok())));
    for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
        for pos in [0usize, 1, 7, 8, 15, 17, 39] {
            let mut raw = [b"X-Swar: ".as_slice(), &[b'a'; 41], b"\r\n"].concat();
            raw[8 + pos] = ctrl;
            marbhttp_body::_body_test_harness!(@eq validate_trailers(&raw, &c) => Err(E::TrailerMalformedValue); SecureTrailerIter::new(&raw, c).next().unwrap() => Err(E::TrailerMalformedValue));
        }
    }
    [1usize, 128, 256, 257].into_iter().for_each(|n| assert_eq!(validate_trailers(&[vec![b'X'; n].as_slice(), b": v\r\n"].concat(), &c), if n <= 256 { Ok(()) } else { Err(E::TrailerMalformedName) }));
    let lf = b"5\nhello\n0\nX-T: v\nX-U: w\n\n";
    marbhttp_body::_body_test_harness!(@eq validate_trailers(b"X_Bad;1: v\r\n", &c) => Err(E::TrailerUnderscore); validate_trailers(b"X_Bad;1: v\r\n", &len) => Err(E::TrailerMalformedName); drive_ch(lf, ns, 1).unwrap() => (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()));
    check_iter_fold(&[(b"", c), (b"grpc-status:\t 0 \r\nX-Ok:  v \t\r\n", c), (b"X-A: 1\r\nHost: bad\r\nX-C: 3\r\n", c), (b"X_Ok:  1 \r\n", len)]);
}

#[test]
fn framing_streaming_dos_resets_and_bounds() {
    let (c, rc) = (C::default(), C::new().with_max_body(32).with_strict_no_underscores(true));
    test_shared_streaming_dos_and_resets(c, C::new().with_max_body(4 * 1024 * 1024), rc);
    mk!(@rf 100, Some(5), false, Other => Ok(F::NoBody); 204, Some(5), false, Other => Ok(F::NoBody); 304, Some(5), true, Other => Ok(F::NoBody); 200, Some(9), false, Head => Ok(F::NoBody); 200, Some(9), false, Connect => Ok(F::NoBody); 407, Some(15), false, Connect => Ok(F::ContentLength(15)); 200, None, true, Other => Ok(F::Chunked); 200, None, false, Other => Ok(F::CloseDelimited); 200, Some(5), true, Other => Err(E::FramingConflict));
    let mut d = SecureBodyDecoder::from_secure_outcome(&mk!(@req None, true), rc).unwrap();
    marbhttp_body::_body_test_harness!(@eq framing_from_secure_outcome(&mk!(@req None, false)) => Ok(F::NoBody); framing_from_secure_outcome(&mk!(@req Some(7), false)) => Ok(F::ContentLength(7)); framing_from_secure_outcome(&mk!(@req Some(7), true)) => Err(E::FramingConflict); framing_from_secure_response_outcome(&mk!(@resp 200, None, true), M::Other) => Ok(F::Chunked); d.step(b"0\r\nX_Bad: 1\r\n\r\n") => Err(E::TrailerUnderscore); d.reset(F::Chunked) => Ok(()); drive_uni(&mut d, b"2\r\nhi\r\n0\r\nX-Ok: 1\r\n\r\n", 3, false).unwrap() => (b"hi".to_vec(), 21, b"X-Ok: 1\r\n".to_vec()); d.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); d.framing() => F::NoBody; d.is_done() => true; SecureBodyDecoder::from_secure_response_outcome(&mk!(@resp 200, None, true), M::Other, rc).unwrap().framing() => F::Chunked; SecureBodyDecoder::from_secure_response_outcome(&mk!(@resp 200, None, true), M::Head, rc).unwrap().framing() => F::NoBody);
    marbhttp_body::_body_test_harness!(@disp E; Incomplete; BodyTooLarge; MalformedChunkSize; ChunkSizeOverflow; MalformedChunkExtension; MissingChunkTerminator; MalformedTrailer; TrailerFramingHeader; TrailerUnderscore; TrailerMalformedName; TrailerMalformedValue; FramingConflict; MalformedContentLength; OverheadTooLarge);
    // Exhaustive BodyError -> SecureBodyError conversion (no silent Incomplete swallowing).
    for (be, se) in [
        (marbhttp_body::BodyError::Incomplete, E::Incomplete),
        (marbhttp_body::BodyError::MalformedChunkSize, E::MalformedChunkSize),
        (marbhttp_body::BodyError::ChunkSizeOverflow, E::ChunkSizeOverflow),
        (marbhttp_body::BodyError::MalformedChunkExtension, E::MalformedChunkExtension),
        (marbhttp_body::BodyError::MissingChunkTerminator, E::MissingChunkTerminator),
        (marbhttp_body::BodyError::MalformedTrailer, E::MalformedTrailer),
        (marbhttp_body::BodyError::BodyTooLarge, E::BodyTooLarge),
        (marbhttp_body::BodyError::MalformedContentLength, E::MalformedContentLength),
        (marbhttp_body::BodyError::FramingConflict, E::FramingConflict),
        (marbhttp_body::BodyError::OverheadTooLarge, E::OverheadTooLarge),
    ] {
        assert_eq!(E::from(be), se);
    }
    // Single-pass secure trailer callback, valid tchar punctuation, HTAB/obs-text at all 8-byte lanes, exact max_trailer_line, and premature EOF.
    let (mut body, mut trls) = (Vec::new(), Vec::new());
    let sw = b"4\r\ntest\r\n0\r\n!#$%&'*+-.^`|~: \tok\x80\xff \r\nX-2: v\r\n\r\n";
    assert_eq!(decode_secure_chunked_with_trailer_cb(sw, &c, |s| body.extend_from_slice(s), |t| trls.push(t)), Ok(sw.len()));
    assert_eq!((body.as_slice(), trls), (b"test".as_slice(), vec![Trailer { name: b"!#$%&'*+-.^`|~", value: b"ok\x80\xff" }, Trailer { name: b"X-2", value: b"v" }]));
    for valid in [b'\t', 0x80u8, 0xFF] {
        for pos in 0..=16usize {
            let mut raw = [b"X-Ok: ".as_slice(), &[b'a'; 24], b"\r\n"].concat();
            raw[6 + pos] = valid;
            assert_eq!(validate_trailers(&raw, &c), Ok(()));
        }
    }
    assert_eq!((validate_trailers(b"X-T: 123\r\n", &C::new().with_max_trailer_line(8)), validate_trailers(b"X-T: 1234\r\n", &C::new().with_max_trailer_line(8))), (Ok(()), Err(E::MalformedTrailer)));
    for partial in [b"".as_slice(), b"5\r\nhe", b"5\r\nhello", b"5\r\nhello\r\n0\r\nX-A: 1\r\n"] {
        let (mut ch, mut ip, mut uni) = (SecureChunkedDecoder::new(c), SecureInPlaceChunkedDecoder::new(c), SecureBodyDecoder::new(F::Chunked, c).unwrap());
        let _ = ch.step(partial);
        let _ = ip.step(&mut partial.to_vec());
        let _ = uni.step(partial);
        assert_eq!((ch.finish_eof(), ip.finish_eof(), uni.finish_eof()), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
    }
    assert!(core::mem::size_of::<SecureChunkedDecoder>() <= 104 && core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104 && core::mem::size_of::<SecureBodyDecoder>() < 144);
}

#[test]
fn secure_decoder_accessors_and_stacked_te_framing() {
    let cfg = C::new().with_max_body(64);
    assert!(!cfg.allow_te_list);
    assert_eq!((SecureChunkedDecoder::new(cfg).config(), SecureInPlaceChunkedDecoder::new(cfg).config()), (cfg, cfg));
    let mut d = SecureBodyDecoder::new(F::NoBody, cfg).unwrap();
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof(), d.config()), (Some(0), 0, false, cfg));
    d.reset(F::ContentLength(4)).unwrap();
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(4), 0, false));
    assert_eq!(d.step(b"ab"), Ok(Step::Data { data: b"ab", consumed: 2 }));
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(2), 2, false));
    assert_eq!(d.step(b"cd"), Ok(Step::Data { data: b"cd", consumed: 2 }));
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(0), 4, false));
    d.reset(F::Chunked).unwrap();
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (None, 0, false));
    assert_eq!(d.step(b"2\r\nhi\r\n0\r\nX-Ok: 1\r\n\r\n"), Ok(Step::Data { data: b"hi", consumed: 7 }));
    assert_eq!((d.remaining(), d.wire_read(), d.total_decoded(), d.needs_eof()), (None, 7, 2, false));
    assert_eq!(d.step(b"0\r\nX-Ok: 1\r\n\r\n"), Ok(Step::End { trailers: b"X-Ok: 1\r\n", consumed: 14 }));
    assert_eq!((d.remaining(), d.wire_read(), d.total_decoded(), d.needs_eof()), (Some(0), 21, 2, false));
    d.reset(F::CloseDelimited).unwrap();
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (None, 0, true));
    assert_eq!(d.step(b"xy"), Ok(Step::Data { data: b"xy", consumed: 2 }));
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (None, 2, true));
    assert_eq!(d.finish_eof(), Ok(()));
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(0), 2, false));
    d.reset(F::NoBody).unwrap();
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof()), (Some(0), 0, false));

    let (strict, stacked) = (C::new(), C::new().with_allow_te_list(true));
    assert!(stacked.allow_te_list);
    type TeCase<'a> = (&'a [(&'a [u8], &'a [u8])], u8, Result<F, E>, Result<F, E>);
    let te_cases: &[TeCase<'_>] = &[
        (&[(b"Transfer-Encoding", b"chunked")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[(b"Transfer-Encoding", b"gzip, chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[(b"Transfer-Encoding", b"gzip"), (b"Transfer-Encoding", b"chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[(b"Transfer-Encoding", b"x-gzip, deflate"), (b"Transfer-Encoding", b"compress, CHUNKED")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[(b"Transfer-Encoding", b"chunked, gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"chunked"), (b"Transfer-Encoding", b"gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"chunked, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"chunked"), (b"Transfer-Encoding", b"chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"gzip, , chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"gzip;q=1, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"gzip, chunked")], 0, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"gzip, chunked"), (b"Content-Length", b"5")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
    ];
    for &(pairs, ver, exp_strict, exp_stacked) in te_cases {
        assert_eq!(framing_from_secure_request_headers(pairs.iter().copied(), ver, &strict), exp_strict);
        assert_eq!(framing_from_secure_request_headers(pairs.iter().copied(), ver, &stacked), exp_stacked);
        assert_eq!(framing_from_secure_response_headers(pairs.iter().copied(), ver, 200, M::Other, &stacked), exp_stacked);
        assert_eq!(SecureBodyDecoder::from_request_headers(pairs.iter().copied(), ver, strict).map(|u| u.framing()), exp_strict);
        assert_eq!(SecureBodyDecoder::from_request_headers(pairs.iter().copied(), ver, stacked).map(|u| u.framing()), exp_stacked);
        assert_eq!(SecureBodyDecoder::from_response_headers(pairs.iter().copied(), ver, 200, M::Other, stacked).map(|u| u.framing()), exp_stacked);
    }
    assert_eq!(framing_from_secure_response_headers([(b"Transfer-Encoding".as_slice(), b"gzip, chunked".as_slice())], 1, 204, M::Other, &stacked), Ok(F::NoBody));
    let mut dec = SecureBodyDecoder::from_request_headers([(b"Transfer-Encoding".as_slice(), b"gzip, chunked".as_slice())], 1, stacked).unwrap();
    assert_eq!(drive_uni(&mut dec, b"3\r\nabc\r\n0\r\nX-Ok: 1\r\n\r\n", 3, false).unwrap(), (b"abc".to_vec(), 22, b"X-Ok: 1\r\n".to_vec()));
}
