use marbhttp_body_secure::*;
use marbhttp_header_secure::{SecureOutcome as SO, SecureResponseOutcome as SRO, Span};
use {RequestMethod as M, SecureBodyConfig as C, SecureBodyError as E, SecureFraming as F};

marbhttp_body::_body_test_harness! {
    C, E, F, SecureClDecoder, SecureCloseDelimitedDecoder, SecureChunkedDecoder, SecureInPlaceChunkedDecoder,
    SecureBodyDecoder, SecureTrailerIter, decode_secure_cl, decode_secure_chunked_with,
    decode_secure_chunked_with_trailers, decode_secure_chunked_in_place
}

macro_rules! mk {
    (@req $cl:expr, $ch:expr) => { SO { consumed: 0, method: Span::default(), path: Span::default(), version: 1, header_count: 0, content_length: $cl, is_chunked: $ch, host: None, upgrade: None, h2c_upgrade: false, connection: Default::default() } };
    (@resp $code:expr, $cl:expr, $ch:expr) => { SRO { consumed: 32, version: 1, code: $code, reason: Span { off: 13, len: 2 }, header_count: 1, content_length: $cl, is_chunked: $ch, upgrade: None, h2c_upgrade: false, connection: Default::default() } };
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
