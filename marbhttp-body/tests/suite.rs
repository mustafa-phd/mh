use marbhttp_body::*;
use {BodyError as E, Framing as F, RequestMethod as M};

marbhttp_body::_body_test_harness! {
    BodyConfig, BodyError, F, ClDecoder, CloseDelimitedDecoder, ChunkedDecoder, InPlaceChunkedDecoder,
    BodyDecoder, TrailerIter, decode_cl, decode_chunked_with, decode_chunked_with_trailers, decode_chunked_in_place
}

macro_rules! tm {
    (@sz $c:ident; $($w:literal => $sz:expr, $p:expr);*) => { $(assert_eq!(parse_chunk_size_line($w, 0, &$c), Ok(($sz, $p)));)* };
    (@sze $($w:literal, $cf:expr => $e:ident);*) => { $(assert_eq!(parse_chunk_size_line($w, 0, &$cf), Err(E::$e));)* };
    (@req $($r:literal => $e:expr);*) => { $({ let mut q = marbhttp_header::span::Request::default(); marbhttp_header::span::parse_request($r, &mut q).unwrap(); assert_eq!(framing_from_request($r, &q), $e); })* };
    (@resp $($r:literal, $m:ident => $e:expr);*) => { $({ let mut q = marbhttp_header::span::Response::default(); marbhttp_header::span::parse_response($r, &mut q).unwrap(); assert_eq!(framing_from_response($r, &q, M::$m), $e); })* };
}

#[test]
fn chunk_size_extensions_cwe444_and_nonstrict_matrix() {
    let (c, ns, c4, b8) = (BodyConfig::default(), BodyConfig::default().with_strict_crlf(false), BodyConfig::default().with_max_extension(4), BodyConfig::default().with_max_extension(8));
    tm!(@sz c; b"0\r\n" => 0, 3; b"f\r\n" => 15, 3; b"40\r\n" => 64, 4; b"400\r\n" => 1024, 5; b"ffff\r\nXX" => 0xffff, 6; b"10000\r\n" => 0x10000, 7; b"40000\r\nP" => 0x40000, 7; b"100000\r\n" => 0x100000, 8; b"1234567\r\n" => 0x1234567, 9; b"DeAdBeEf\r\n" => 0xdead_beef, 10; b"ffffffffffffffff\r\n" => u64::MAX, 18; b"5 ;ext\r\n" => 5, 8; b"5\t;e\r\n" => 5, 6; b"10000 \t;e\r\n" => 0x10000, 11);
    tm!(@sze b"", c => Incomplete; b"a", c => Incomplete; b"ffff\r", c => Incomplete; b"10000\r", c => Incomplete; b"ffffffffffffffff", c => Incomplete; b"5 ", c => Incomplete; b"5 \r\n", c => MalformedChunkSize; b"5 x\r\n", c => MalformedChunkSize; b"5     \r\n", c4 => MalformedChunkSize; b"10000\rX", c => MalformedChunkSize; b"10000000000000000\r\n", c => ChunkSizeOverflow; b"00000000000000001\r\n", c => ChunkSizeOverflow; b"5;123456789", b8 => MalformedChunkExtension);
    assert!(matches!(marbhttp_header::parse_chunk_size(b"5 ;ext\r\n").unwrap(), marbhttp_header::Status::Complete((8, 5))));
    marbhttp_body::_body_test_harness!(@eq parse_chunk_size_line(b"10000\nD", 0, &c) => Err(E::MalformedChunkSize); parse_chunk_size_line(b"10000\nD", 0, &ns) => Ok((0x10000, 6)));
    for w in
        [b"5;ext\r\nhello\r\n0\r\n\r\n".as_slice(), b"5;ext=\"a;b\"\r\nhello\r\n0\r\n\r\n", b"5 ;a=1;b=2;flag\r\nhello\r\n0\r\n\r\n", b"5\t;ext=\tval\r\nhello\r\n0;final=yes\r\n\r\n", b"000000005\r\nhello\r\n0\r\n\r\n"]
    {
        let (mut out, mut ip) = (Vec::new(), w.to_vec());
        marbhttp_body::_body_test_harness!(@eq decode_chunked_with(w, &c, |s| out.extend_from_slice(s)) => Ok(w.len()); out.as_slice() => b"hello"; drive_ch(w, c, 3).unwrap().0.as_slice() => b"hello"; decode_chunked_in_place(&mut ip, &c).unwrap().body(&ip) => b"hello");
    }
    marbhttp_body::_body_test_harness!(@all all_err, E; b"1;123456789\r\nx\r\n0\r\n\r\n", b8 => MalformedChunkExtension; b"5\r\nhello\r\n0\r\n\r\n", c.with_max_body(4) => BodyTooLarge; b"0\r\nbadline\r\n\r\n", c => MalformedTrailer; b"0\r\nX-1: a\r\nX-2: b\r\nX-3: c", c.with_max_trailers(2) => MalformedTrailer);
    let (lf, mut ip) = (b"5\nhello\n0\nX-T: v\nX-U: w\n\n", b"5\nhello\n0\nX-T: v\nX-U: w\n\n".to_vec());
    let (dec, ipr) = (decode_chunked_with_trailers(lf, &ns, |_| {}).unwrap(), decode_chunked_in_place(&mut ip, &ns).unwrap());
    marbhttp_body::_body_test_harness!(@eq dec.consumed => lf.len(); dec.trailers => b"X-T: v\nX-U: w\n"; ipr.body(&ip) => b"hello"; ipr.trailers(&ip) => b"X-T: v\nX-U: w\n"; drive_ch(lf, ns, 1).unwrap() => (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()); TrailerIter::new(dec.trailers, ns).map(Result::unwrap).collect::<Vec<_>>() => vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]);
}

#[test]
fn streaming_dos_trailers_framing_resets_and_diff() {
    let (c, ns, c8, cr) = (BodyConfig::default(), BodyConfig::default().with_strict_crlf(false), BodyConfig::default().with_max_trailer_line(8), BodyConfig::new().with_max_body(32).with_max_extension(8));
    test_shared_streaming_dos_and_resets(c, BodyConfig::new().with_max_body(4 * 1024 * 1024), cr);
    let (p6000, mut piped) = (pad_trl(6000), b"5\r\nhello\r\n0\r\nX-A: 1\r\n\r\n".to_vec());
    let piped_n = piped.len();
    piped.resize(110_000, b'P');
    let ratio = |t: usize| {
        let mut v = [format!("{:x}\r\n", 34_133usize).as_bytes(), &vec![b'a'; 34_133], b"\r\n0\r\n"].concat();
        while v.len() + p6000.len() + 11 <= t {
            v.extend_from_slice(&p6000);
        }
        [v.as_slice(), &pad_trl(t - 11 - v.len()), b"\r\n"].concat()
    };
    marbhttp_body::_body_test_harness!(@eq decode_chunked_with(&piped, &c, |_| {}) => Ok(piped_n); decode_chunked_in_place(&mut piped.clone(), &c).unwrap().consumed => piped_n; decode_chunked_with(&ratio(136_535), &c, |_| {}) => Ok(136_535); decode_chunked_with(&ratio(136_536), &c, |_| {}) => Err(E::OverheadTooLarge));
    (0..=24).for_each(|pad| { let mk = |s: &[u8]| [vec![b'x'; pad].as_slice(), s].concat(); marbhttp_body::_body_test_harness!(@eq line_end(&mk(b"\r\n"), 0, true) => Ok(Some(pad + 2)); line_end(&mk(b"\n"), 0, true) => Err(E::MalformedTrailer); line_end(&mk(b"\n"), 0, false) => Ok(Some(pad + 1)); line_end(&mk(b"\rX"), 0, false) => Err(E::MalformedTrailer); line_end(&mk(b"\r"), 0, true) => Ok(None)); });
    (1..=20).for_each(|n| {
        (0..=20).for_each(|v| assert_eq!(trailer_step(&[vec![b'N'; n].as_slice(), b":", &vec![b'v'; v], b"\r\n"].concat(), 0, &c).unwrap().map(|s| (s.colon, s.eol, s.after)), Some((n, n + 1 + v, n + 3 + v))))
    });
    let mut seen = Vec::new();
    for_each_trailer_line(b"X-T: v\nX-U: w\n", &ns, |a, b, c, d| seen.push((a, b, c, d))).unwrap();
    assert_eq!(seen, vec![(0, 3, 4, 2), (7, 3, 11, 2)]);
    check_iter_fold(&[(b"", c), (b"X-A: \t 1 \r\nX-B: 2\r\n", c), (b"X-A: 1\r\nbad\r\nX-C: 3\r\n", c), (b"X-A: 1\r\nX-B: 2\r\n", c.with_max_trailers(1)), (b"X-A: 123456\r\n", c8)]);
    tm!(@req b"POST /x HTTP/1.1\r\nContent-Length: 7\r\n\r\n" => Ok(F::ContentLength(7)); b"POST /x HTTP/1.1\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n" => Err(E::FramingConflict); b"POST /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n" => Err(E::FramingConflict); b"POST /x HTTP/1.1\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n" => Ok(F::Chunked));
    tm!(@resp b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n", Other => Ok(F::NoBody); b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", Other => Ok(F::NoBody); b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n", Other => Ok(F::NoBody); b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", Head => Ok(F::NoBody); b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n", Connect => Ok(F::NoBody); b"HTTP/1.1 407 Proxy\r\nContent-Length: 15\r\n\r\n", Connect => Ok(F::ContentLength(15)); b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", Other => Ok(F::Chunked); b"HTTP/1.1 200 OK\r\n\r\n", Other => Ok(F::CloseDelimited); b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n", Other => Err(E::MalformedContentLength); b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", Other => Err(E::FramingConflict));
    let (mut d, req_raw, resp_raw, mut req, mut resp) = (
        BodyDecoder::new(F::Chunked, cr).unwrap(),
        b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        marbhttp_header::span::Request::default(),
        marbhttp_header::span::Response::default(),
    );
    let (hl, rhl) = (marbhttp_header::span::parse_request(req_raw, &mut req).unwrap(), marbhttp_header::span::parse_response(resp_raw, &mut resp).unwrap());
    let mut sh = [marbhttp_header::EMPTY_HEADER; 4];
    let mut sreq = marbhttp_header::Request::new(&mut sh);
    let shl = sreq.parse(req_raw).unwrap().unwrap();
    let mut rsh = [marbhttp_header::EMPTY_HEADER; 4];
    let mut sresp = marbhttp_header::Response::new(&mut rsh);
    let srhl = sresp.parse(resp_raw).unwrap().unwrap();
    marbhttp_body::_body_test_harness!(@eq M::from_bytes(b"HEAD") => M::Head; M::from_bytes(b"CONNECT") => M::Connect; M::from_bytes(b"head") => M::Other; d.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); d.framing() => F::NoBody; d.is_done() => true; drive_uni(&mut BodyDecoder::from_request(req_raw, &req, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0 => b"hello"; drive_uni(&mut BodyDecoder::from_response(resp_raw, &resp, M::Other, cr).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0 => b"abc"; drive_uni(&mut BodyDecoder::from_request_headers(sreq.headers, sreq.version.unwrap(), cr).unwrap(), &req_raw[shl..], 3, false).unwrap().0 => b"hello"; drive_uni(&mut BodyDecoder::from_response_headers(sresp.headers, sresp.version.unwrap(), sresp.code.unwrap(), M::Other, cr).unwrap(), &resp_raw[srhl..], 3, false).unwrap().0 => b"abc"; drive_uni(&mut BodyDecoder::from_span_headers(req_raw, &req.headers[..req.count], req.version, F::NoBody, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0 => b"hello"; framing_from_response_headers(sresp.headers, 1, 200, M::Head) => Ok(F::NoBody));
    marbhttp_body::_body_test_harness!(@disp E; Incomplete; BodyTooLarge; MalformedChunkSize; ChunkSizeOverflow; MalformedChunkExtension; MissingChunkTerminator; MalformedTrailer; BodyTooLarge; MalformedContentLength; FramingConflict; OverheadTooLarge);
    assert!(!format!("{}{}", CrlfError::Incomplete, CrlfError::Invalid).is_empty() && core::mem::size_of::<BodyDecoder>() < 136);
}
