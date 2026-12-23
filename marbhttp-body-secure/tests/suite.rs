use marbhttp_body_secure::*;
use marbhttp_header_secure::{SecureMetadata as SM, SecureOutcome as SO, SecureResponseOutcome as SRO, Span};
use {RequestMethod as M, SecureBodyConfig as C, SecureBodyError as E, SecureFraming as F};

type Run = (Vec<u8>, usize, Vec<u8>);

fn abusive(n: usize, term: bool) -> Vec<u8> {
    let mut b: Vec<u8> = (0..n).flat_map(|_| [b"1;".as_slice(), &[b'e'; 1024], b"\r\nX\r\n"].concat()).collect();
    if term {
        b.extend_from_slice(b"0\r\n\r\n");
    }
    b
}

fn pad_trl(n: usize) -> Vec<u8> {
    [b"X-Pad: ".as_slice(), &vec![b'a'; n], b"\r\n"].concat()
}

fn drive<D>(d: &mut D, w: &[u8], rs: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, E>, mut eof: impl FnMut(&mut D) -> Result<(), E>) -> Result<Run, E> {
    let (mut cur, mut avail, mut body) = (0, if rs == 1 { 0 } else { rs.min(w.len()) }, Vec::new());
    loop {
        match step(d, &w[cur..avail])? {
            Step::Data { data, consumed } => {
                body.extend_from_slice(data);
                cur += consumed;
                avail = avail.max(cur);
            }
            Step::End { trailers, consumed } => return Ok((body, cur + consumed, trailers.to_vec())),
            Step::Incomplete { consumed } => {
                cur += consumed;
                avail = avail.max(cur);
                if consumed == 0 {
                    if avail >= w.len() {
                        eof(d)?;
                        return Ok((body, cur, Vec::new()));
                    }
                    avail = avail.saturating_add(rs).min(w.len());
                }
            }
        }
    }
}

fn drive_ch(w: &[u8], c: C, rs: usize) -> Result<Run, E> {
    let mut d = SecureChunkedDecoder::new(c);
    let r = drive(&mut d, w, rs, SecureChunkedDecoder::step, |_| Err(E::Incomplete))?;
    assert!(d.is_done() && d.wire_read() == r.1 as u64 && d.total_read() == r.1 as u64 && d.finish_eof() == Ok(()));
    Ok(r)
}

fn drive_uni(d: &mut SecureBodyDecoder, w: &[u8], rs: usize, eof: bool) -> Result<Run, E> {
    let r = drive(d, w, rs, SecureBodyDecoder::step, |d| if eof { d.finish_eof() } else { Err(E::Incomplete) })?;
    assert!(d.is_done() && d.total_decoded() == r.0.len() as u64 && d.wire_read() == r.1 as u64 && d.remaining() == Some(0) && !d.needs_eof() && d.finish_eof() == Ok(()));
    Ok(r)
}

fn drive_ip(w: &[u8], c: C, rs: usize) -> Result<Run, E> {
    let (mut d, mut work, mut body, mut src, mut tot) = (SecureInPlaceChunkedDecoder::new(c), Vec::new(), Vec::new(), 0, 0);
    loop {
        if src < w.len() {
            let n = (src + rs).min(w.len());
            work.extend_from_slice(&w[src..n]);
            src = n;
        }
        match d.step(&mut work)? {
            InPlaceStep::Incomplete { written, consumed } => {
                assert!(written <= consumed);
                body.extend_from_slice(&work[..written]);
                work.drain(..consumed);
                tot += consumed;
                if src >= w.len() && consumed == 0 {
                    return Err(E::Incomplete);
                }
            }
            InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => {
                assert!(written <= ts && ts <= te && te <= consumed && d.is_done() && d.finish_eof() == Ok(()));
                body.extend_from_slice(&work[..written]);
                return Ok((body, tot + consumed, work[ts..te].to_vec()));
            }
        }
    }
}

fn all_err(w: &[u8], c: C, e: E) {
    let mut u = SecureBodyDecoder::new(F::Chunked, c).unwrap();
    assert_eq!(
        [
            decode_secure_chunked_with(w, &c, |_| {}).unwrap_err(),
            decode_secure_chunked_with_trailers(w, &c, |_| {}).unwrap_err(),
            drive_ch(w, c, usize::MAX).unwrap_err(),
            drive_ch(w, c, 1).unwrap_err(),
            decode_secure_chunked_in_place(&mut w.to_vec(), &c).unwrap_err(),
            drive_ip(w, c, 1).unwrap_err(),
            drive_uni(&mut u, w, usize::MAX, false).unwrap_err(),
        ],
        [e; 7]
    );
}

fn check_iter_fold(cases: &[(&[u8], C)]) {
    for &(raw, conf) in cases {
        let (mut it, mut f_out) = (SecureTrailerIter::new(raw, conf), Vec::new());
        let n_out: Vec<_> = it.by_ref().collect();
        SecureTrailerIter::new(raw, conf).for_each(|v| f_out.push(v));
        assert_eq!((f_out, it.next()), (n_out, None));
    }
}

fn assert_copy<T: Copy>(_: T) {}

type SharedTeCase<'a> = (&'a [(&'a str, &'a [u8])], u8, Result<F, E>, Result<F, E>);

fn shared_te_and_ows_cases() -> &'static [SharedTeCase<'static>] {
    &[
        (&[("Transfer-Encoding", b"chunked")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"chunked ")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"chunked\t")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b" \tchunked \t")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"   ")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"chunked\x0b")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Content-Length", b"5 ")], 1, Ok(F::ContentLength(5)), Ok(F::ContentLength(5))),
        (&[("Content-Length", b"5\t ")], 1, Ok(F::ContentLength(5)), Ok(F::ContentLength(5))),
        (&[("Content-Length", b" \t42\t ")], 1, Ok(F::ContentLength(42)), Ok(F::ContentLength(42))),
        (&[("Content-Length", b"5 0")], 1, Err(E::MalformedContentLength), Err(E::MalformedContentLength)),
        (&[("Content-Length", b"5\x0b")], 1, Err(E::MalformedContentLength), Err(E::MalformedContentLength)),
        (&[("Content-Length", b"   ")], 1, Err(E::MalformedContentLength), Err(E::MalformedContentLength)),
        (&[("Transfer-Encoding", b"gzip, chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"gzip, deflate, CHUNKED")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"x-gzip, compress, chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b" gzip , \t chunked ")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"gzip"), ("Transfer-Encoding", b"chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"gzip, deflate"), ("Transfer-Encoding", b"compress, chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"chunked, gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"chunked"), ("Transfer-Encoding", b"gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"chunked, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"chunked"), ("Transfer-Encoding", b"chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, chunked, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, deflate")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b", chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, , chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, chunked,")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip"), ("Transfer-Encoding", b""), ("Transfer-Encoding", b"chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"bad token, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip;q=1, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, chunked")], 0, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, chunked"), ("Content-Length", b"5")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Content-Length", b"5"), ("Transfer-Encoding", b"gzip, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
    ]
}

fn mk_req(cl: Option<u64>, ch: bool) -> SO {
    SO::_from_meta(0, Span::default(), Span::default(), 1, 0, SM::_new(cl, ch, None, None, false, Default::default()))
}

fn mk_resp(code: u16, cl: Option<u64>, ch: bool) -> SRO {
    SRO::_from_meta(32, 1, code, Span { off: 13, len: 2 }, 1, SM::_new(cl, ch, None, None, false, Default::default()))
}

#[test]
fn policy_precedence_cwe444_swar_and_trailer_iter() {
    let (c, len, ns, lim) = (C::default(), C::new().with_strict_no_underscores(false), C::new().with_strict_crlf(false), C::new().with_max_trailer_line(8).with_max_trailers(2));
    for &(w, cfg, e) in &[
        (b"0\r\nContent-Length: 5\r\n\r\n".as_slice(), c, E::TrailerFramingHeader),
        (b"0\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n", c, E::TrailerFramingHeader),
        (b"0\r\nhOsT: evil\r\n\r\n", c, E::TrailerFramingHeader),
        (b"0\r\nContent_Length: 5\r\n\r\n", c, E::TrailerFramingHeader),
        (b"0\r\nContent_Length: 5\r\n\r\n", len, E::TrailerFramingHeader),
        (b"0\r\nH_o_s_t: evil\r\n\r\n", len, E::TrailerFramingHeader),
        (b"0\r\nX_Custom: v\r\n\r\n", c, E::TrailerUnderscore),
        (b"0\r\nBad;Name: v\r\n\r\n", c, E::TrailerMalformedName),
        (b"0\r\n X-Fold: v\r\n\r\n", c, E::TrailerMalformedName),
        (b"0\r\nX-T: a\x01b\r\n\r\n", c, E::TrailerMalformedValue),
        (b"0\r\nX-T: a\x7fb\r\n\r\n", c, E::TrailerMalformedValue),
        (b"0\r\nnocolon\r\n\r\n", c, E::MalformedTrailer),
        (b"0\r\n:empty\r\n\r\n", c, E::MalformedTrailer),
        (b"0\r\nX-T: 1234\r\n\r\n", lim, E::MalformedTrailer),
        (b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", lim, E::MalformedTrailer),
        (b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", c, E::MalformedChunkExtension),
        (b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", C::new().with_max_body(4), E::BodyTooLarge),
        (b"0\r\nBad;Name: val", c, E::Incomplete),
    ] {
        all_err(w, cfg, e);
    }
    assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &len, |_| {}).is_ok() && decode_secure_chunked_with(b"0\r\nX-V: ok\t\x80\xff\r\n\r\n", &c, |_| {}).is_ok());
    (1..=20).for_each(|n| (0..=24).for_each(|v| assert!(validate_trailers(&[vec![b'X'; n].as_slice(), b":", &vec![b'v'; v], b"\r\n"].concat(), &c).is_ok())));
    for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
        for pos in [0usize, 1, 7, 8, 15, 17, 39] {
            let mut raw = [b"X-Swar: ".as_slice(), &[b'a'; 41], b"\r\n"].concat();
            raw[8 + pos] = ctrl;
            assert_eq!(validate_trailers(&raw, &c), Err(E::TrailerMalformedValue));
            assert_eq!(SecureTrailerIter::new(&raw, c).next().unwrap(), Err(E::TrailerMalformedValue));
        }
    }
    [1usize, 128, 256, 257].into_iter().for_each(|n| assert_eq!(validate_trailers(&[vec![b'X'; n].as_slice(), b": v\r\n"].concat(), &c), if n <= 256 { Ok(()) } else { Err(E::TrailerMalformedName) }));
    let lf = b"5\nhello\n0\nX-T: v\nX-U: w\n\n";
    assert_eq!(validate_trailers(b"X_Bad;1: v\r\n", &c), Err(E::TrailerUnderscore));
    assert_eq!(validate_trailers(b"X_Bad;1: v\r\n", &len), Err(E::TrailerMalformedName));
    assert_eq!(drive_ch(lf, ns, 1).unwrap(), (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()));
    check_iter_fold(&[(b"", c), (b"grpc-status:\t 0 \r\nX-Ok:  v \t\r\n", c), (b"X-A: 1\r\nHost: bad\r\nX-C: 3\r\n", c), (b"X_Ok:  1 \r\n", len)]);
}

#[test]
fn rfc9110_6_5_1_forbidden_trailers_matrix() {
    let (strict, lenient) = (C::default(), C::new().with_strict_no_underscores(false));
    let forbidden: &[&[u8]] = &[
        b"TE",
        b"Host",
        b"Range",
        b"Cookie",
        b"Expect",
        b"Pragma",
        b"Trailer",
        b"Upgrade",
        b"If-Match",
        b"If-Range",
        b"Connection",
        b"Keep-Alive",
        b"Set-Cookie",
        b"Content-Type",
        b"Max-Forwards",
        b"Authorization",
        b"Cache-Control",
        b"Content-Range",
        b"If-None-Match",
        b"Content-Length",
        b"HTTP2-Settings",
        b"Content-Encoding",
        b"Proxy-Connection",
        b"WWW-Authenticate",
        b"If-Modified-Since",
        b"Transfer-Encoding",
        b"Proxy-Authenticate",
        b"Authentication-Info",
        b"If-Unmodified-Since",
        b"Proxy-Authorization",
        b"Proxy-Authentication-Info",
    ];
    for &hdr in forbidden {
        let raw = [hdr, b": val\r\n"].concat();
        assert_eq!(validate_trailers(&raw, &strict), Err(E::TrailerFramingHeader), "failed to reject {:?}", String::from_utf8_lossy(hdr));
        assert_eq!(SecureTrailerIter::new(&raw, strict).next().unwrap(), Err(E::TrailerFramingHeader));
        let wire = [b"0\r\n".as_slice(), &raw, b"\r\n"].concat();
        all_err(&wire, strict, E::TrailerFramingHeader);
        // Underscore-obfuscated form rejected even when strict_no_underscores=false.
        let obf: Vec<u8> = hdr.iter().map(|&b| if b == b'-' { b'_' } else { b.to_ascii_lowercase() }).collect();
        let obf_raw = [b"0\r\n".as_slice(), &obf, b": val\r\n\r\n"].concat();
        all_err(&obf_raw, lenient, E::TrailerFramingHeader);
    }
    // Stripped underscore smuggling on auth/cookie/range/framing trailers.
    for &obf in &[b"A_u_t_h_o_r_i_z_a_t_i_o_n".as_slice(), b"C_o_o_k_i_e", b"R_a_n_g_e", b"S_e_t_-_C_o_o_k_i_e", b"T_r_a_i_l_e_r"] {
        let raw = [obf, b": evil\r\n"].concat();
        assert_eq!(validate_trailers(&raw, &lenient), Err(E::TrailerFramingHeader));
    }
    // Legitimate trailers remain accepted.
    for &ok_trl in &[b"X-Checksum: sha256=abc\r\n".as_slice(), b"Server-Timing: db;dur=5\r\n", b"grpc-status: 0\r\n", b"ETag: \"v1\"\r\n", b"Digest: sha-256=xyz\r\n"] {
        assert_eq!(validate_trailers(ok_trl, &strict), Ok(()));
    }
}

#[test]
fn framing_streaming_dos_resets_and_bounds() {
    let (c, c4m, rc) = (C::default(), C::new().with_max_body(4 * 1024 * 1024), C::new().with_max_body(32).with_strict_no_underscores(true));
    for &(w, e) in &[
        (b"-5\r\nhello\r\n0\r\n\r\n".as_slice(), E::MalformedChunkSize),
        (b"+5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b" 5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"\t5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"0x5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"\r\n", E::MalformedChunkSize),
        (b";ext\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"5   \r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"5\nhello\n0\n\n", E::MalformedChunkSize),
        (b"10000000000000000\r\n", E::ChunkSizeOverflow),
        (b"00000000000000001\r\n", E::ChunkSizeOverflow),
        (b"5\r\nhello0\r\n\r\n", E::MissingChunkTerminator),
        (b"5\r\nhello\n0\r\n\r\n", E::MissingChunkTerminator),
        (b"5\r\nhello\rX0\r\n\r\n", E::MissingChunkTerminator),
        (b"1;a\x00b\r\nx\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"1;a\x7fb\r\nx\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5;====\"unterm\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5;\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5;=v\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5;a=1 \r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5\r\nhello\r\n0\r\nX-T: v\n\r\n", E::MalformedTrailer),
        (b"5\r\nhello\r\n0\r\nX-T: v\r\n\n", E::MalformedTrailer),
        (b"5\r\nhel", E::Incomplete),
    ] {
        all_err(w, c, e);
    }
    let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
    let exp = (b"hello0123456789abcdef!".to_vec(), ch_w.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".to_vec());
    for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
        assert_eq!((drive_ch(ch_w, c, win).unwrap(), drive_ip(ch_w, c, win).unwrap(), drive_uni(&mut SecureBodyDecoder::new(F::Chunked, c).unwrap(), ch_w, win, false).unwrap()), (exp.clone(), exp.clone(), exp.clone()));
    }
    let p6000 = pad_trl(6000);
    assert!(decode_secure_chunked_with(&abusive(90, true), &c, |_| {}).is_ok());
    for case in [
        &abusive(150, true),
        &[abusive(99, false).as_slice(), b"0\r\nX-P: ", &[b'p'; 600]].concat(),
        &[b"0\r\n".as_slice(), &p6000.repeat(17), b"X-Tail: ", &[b't'; 400]].concat(),
        &[b"0\r\n".as_slice(), &p6000.repeat(18)].concat(),
    ] {
        assert_eq!(
            [decode_secure_chunked_with(case, &c, |_| {}).unwrap_err(), decode_secure_chunked_with_trailers(case, &c, |_| {}).unwrap_err(), decode_secure_chunked_in_place(&mut case.clone(), &c).unwrap_err()],
            [E::OverheadTooLarge; 3]
        );
    }
    let (mut big_w, mut big_b) = (Vec::new(), Vec::new());
    for i in 0..160usize {
        let chunk = vec![(i as u8).wrapping_mul(31); 1024];
        big_w.extend_from_slice(b"400\r\n");
        big_w.extend_from_slice(&chunk);
        big_w.extend_from_slice(b"\r\n");
        big_b.extend_from_slice(&chunk);
    }
    big_w.extend_from_slice(b"0\r\nX-Big: ok\r\n\r\n");
    let exp_big = (big_b, big_w.len(), b"X-Big: ok\r\n".to_vec());
    assert_eq!(drive_ch(&big_w, c4m, 1000).unwrap(), exp_big);
    assert_eq!(drive_ip(&big_w, c4m, 1000).unwrap(), exp_big);

    for &(code, cl, ch, m, expected) in &[
        (100u16, Some(5u64), false, M::Other, Ok(F::NoBody)),
        (204, Some(5), false, M::Other, Ok(F::NoBody)),
        (304, Some(5), true, M::Other, Ok(F::NoBody)),
        (200, Some(9), false, M::Head, Ok(F::NoBody)),
        (200, Some(9), false, M::Connect, Ok(F::NoBody)),
        (407, Some(15), false, M::Connect, Ok(F::ContentLength(15))),
        (200, None, true, M::Other, Ok(F::Chunked)),
        (200, None, false, M::Other, Ok(F::CloseDelimited)),
        (200, Some(5), true, M::Other, Err(E::FramingConflict)),
    ] {
        assert_eq!((framing_from_secure_response(cl, ch, code, m), framing_from_secure_response_outcome(&mk_resp(code, cl, ch), m)), (expected, expected));
    }

    let mut d = SecureBodyDecoder::from_secure_outcome(&mk_req(None, true), rc).unwrap();
    assert_eq!(framing_from_secure_outcome(&mk_req(None, false)), Ok(F::NoBody));
    assert_eq!(framing_from_secure_outcome(&mk_req(Some(7), false)), Ok(F::ContentLength(7)));
    assert_eq!(framing_from_secure_outcome(&mk_req(Some(7), true)), Err(E::FramingConflict));
    assert_eq!(framing_from_secure_response_outcome(&mk_resp(200, None, true), M::Other), Ok(F::Chunked));
    assert_eq!(d.step(b"0\r\nX_Bad: 1\r\n\r\n"), Err(E::TrailerUnderscore));
    assert_eq!(d.reset(F::Chunked), Ok(()));
    assert_eq!(drive_uni(&mut d, b"2\r\nhi\r\n0\r\nX-Ok: 1\r\n\r\n", 3, false).unwrap(), (b"hi".to_vec(), 21, b"X-Ok: 1\r\n".to_vec()));
    assert_eq!(d.reset(F::ContentLength(99)), Err(E::BodyTooLarge));
    assert_eq!(d.framing(), F::NoBody);
    assert!(d.is_done());
    assert_eq!(SecureBodyDecoder::from_secure_response_outcome(&mk_resp(200, None, true), M::Other, rc).unwrap().framing(), F::Chunked);
    assert_eq!(SecureBodyDecoder::from_secure_response_outcome(&mk_resp(200, None, true), M::Head, rc).unwrap().framing(), F::NoBody);

    for e in [
        E::Incomplete,
        E::BodyTooLarge,
        E::MalformedChunkSize,
        E::ChunkSizeOverflow,
        E::MalformedChunkExtension,
        E::MissingChunkTerminator,
        E::MalformedTrailer,
        E::TrailerFramingHeader,
        E::TrailerUnderscore,
        E::TrailerMalformedName,
        E::TrailerMalformedValue,
        E::FramingConflict,
        E::MalformedContentLength,
        E::OverheadTooLarge,
    ] {
        let s = format!("{e}");
        assert!(!s.is_empty() && s != format!("{e:?}"));
    }

    // Exhaustive BodyError -> SecureBodyError conversion.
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
    assert_eq!(decode_secure_cl(b"hello!", 5, &rc), Ok(b"hello".as_slice()));
    assert!(core::mem::size_of::<SecureChunkedDecoder>() <= 104 && core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104 && core::mem::size_of::<SecureBodyDecoder>() < 144);
}

#[test]
fn secure_decoder_accessors_and_cwe444_raw_header_framing() {
    let cfg = C::new().with_max_body(64);
    assert_copy(cfg);
    assert!(!cfg.allow_te_list);
    let (ch, ip) = (SecureChunkedDecoder::new(cfg), SecureInPlaceChunkedDecoder::new(cfg));
    assert_eq!((ch.config(), ch.wire_read(), ip.config(), ip.wire_read()), (cfg, 0, cfg, 0));
    let (mut cl, mut cd) = (SecureClDecoder::new(5, cfg).unwrap(), SecureCloseDelimitedDecoder::new(cfg));
    assert_eq!(cl.step(b"ab"), Ok(Step::Data { data: b"ab", consumed: 2 }));
    assert_eq!(cd.step(b"xyz"), Ok(Step::Data { data: b"xyz", consumed: 3 }));
    assert_eq!((cl.wire_read(), cd.wire_read()), (2, 3));

    let (strict, stacked, lenient) = (C::new(), C::new().with_allow_te_list(true), C::new().with_strict_no_underscores(false));
    assert!(stacked.allow_te_list);
    for &(pairs, ver, exp_strict, exp_stacked) in shared_te_and_ows_cases() {
        let raw: Vec<_> = pairs.iter().map(|&(n, v)| (n.as_bytes(), v)).collect();
        assert_eq!(framing_from_secure_headers(raw.iter().copied(), ver, F::NoBody, &strict), exp_strict);
        assert_eq!(framing_from_secure_request_headers(raw.iter().copied(), ver, &strict), exp_strict);
        assert_eq!(framing_from_secure_request_headers(raw.iter().copied(), ver, &stacked), exp_stacked);
        assert_eq!(framing_from_secure_response_headers(raw.iter().copied(), ver, 200, M::Other, &stacked), exp_stacked);
        assert_eq!(SecureBodyDecoder::from_request_headers(raw.iter().copied(), ver, strict).map(|u| u.framing()), exp_strict);
        assert_eq!(SecureBodyDecoder::from_request_headers(raw.iter().copied(), ver, stacked).map(|u| u.framing()), exp_stacked);
        assert_eq!(SecureBodyDecoder::from_response_headers(raw.iter().copied(), ver, 200, M::Other, stacked).map(|u| u.framing()), exp_stacked);
    }

    // CWE-444 raw-header smuggling matrix across all 5 entry points.
    let check_all_5_err = |hdrs: &[(&[u8], &[u8])], ver: u8, code: u16, method: M, cfg: C| {
        assert_eq!(framing_from_secure_headers(hdrs.iter().copied(), ver, F::NoBody, &cfg), Err(E::FramingConflict));
        assert_eq!(framing_from_secure_request_headers(hdrs.iter().copied(), ver, &cfg), Err(E::FramingConflict));
        assert_eq!(framing_from_secure_response_headers(hdrs.iter().copied(), ver, code, method, &cfg), Err(E::FramingConflict));
        assert_eq!(SecureBodyDecoder::from_request_headers(hdrs.iter().copied(), ver, cfg).map(|u| u.framing()), Err(E::FramingConflict));
        assert_eq!(SecureBodyDecoder::from_response_headers(hdrs.iter().copied(), ver, code, method, cfg).map(|u| u.framing()), Err(E::FramingConflict));
    };
    for obf in [b"Content_Length".as_slice(), b"Transfer_Encoding", b"H_o_s_t", b"C_o_n_n_e_c_t_i_o_n", b"U_p_g_r_a_d_e", b"Http2_Settings", b"C_o_n_t_e_n_t_-_L_e_n_g_t_h"] {
        check_all_5_err(&[(obf, b"5")], 1, 200, M::Other, strict);
        check_all_5_err(&[(obf, b"5")], 1, 200, M::Other, lenient);
        check_all_5_err(&[(obf, b"5")], 1, 204, M::Other, lenient);
        check_all_5_err(&[(obf, b"5")], 1, 200, M::Head, lenient);
    }
    check_all_5_err(&[(b"X_Custom", b"1")], 1, 200, M::Other, strict);
    // Invalid tchar header names, empty names, control bytes / bare LF in values, Connection listing framing headers.
    check_all_5_err(&[(b"", b"1")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"Bad Name", b"1")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"Bad;Name", b"1")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"X-Val", b"abc\x00def")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"X-Val", b"abc\ndef")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"X-Val", b"abc\r\nInject: 1")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"X-Val", b"abc\x7fdef")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"Connection", b"keep-alive, content-length")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"Connection", b"transfer-encoding")], 1, 200, M::Other, strict);
    check_all_5_err(&[(b"Connection", b"host")], 1, 200, M::Other, strict);
    // Duplicate Host and malformed Host on requests.
    assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Host", b"b.com")], 1, &strict), Err(E::FramingConflict));
    assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"evil host".as_slice())], 1, &strict), Err(E::FramingConflict));

    assert_eq!(framing_from_secure_request_headers([(b"X_Custom".as_slice(), b"1".as_slice())], 1, &lenient), Ok(F::NoBody));
    assert_eq!(framing_from_secure_response_headers([(b"X_Custom".as_slice(), b"1".as_slice())], 1, 204, M::Other, &lenient), Ok(F::NoBody));
    for bad_ver in [2u8, 9u8] {
        check_all_5_err(&[], bad_ver, 200, M::Other, strict);
        check_all_5_err(&[], bad_ver, 204, M::Other, strict);
        check_all_5_err(&[], bad_ver, 200, M::Head, strict);
    }

    type BodylessCase<'a> = (&'a [(&'a [u8], &'a [u8])], u16, M, C, Result<F, E>);
    let bodyless_cases: &[BodylessCase<'_>] = &[
        (&[], 100, M::Other, strict, Ok(F::NoBody)),
        (&[(b"Content-Length", b"5")], 100, M::Other, strict, Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"chunked")], 199, M::Other, strict, Err(E::FramingConflict)),
        (&[], 204, M::Other, strict, Ok(F::NoBody)),
        (&[(b"Content-Length", b"0")], 204, M::Other, strict, Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"gzip, chunked")], 204, M::Other, stacked, Err(E::FramingConflict)),
        (&[(b"Content-Length", b"10")], 304, M::Other, strict, Ok(F::NoBody)),
        (&[(b"Transfer-Encoding", b"chunked")], 304, M::Other, strict, Err(E::FramingConflict)),
        (&[(b"Content-Length", b"10"), (b"Transfer-Encoding", b"chunked")], 304, M::Other, strict, Err(E::FramingConflict)),
        (&[(b"Content-Length", b"10")], 200, M::Head, strict, Ok(F::NoBody)),
        (&[(b"Transfer-Encoding", b"gzip, chunked")], 200, M::Head, stacked, Ok(F::NoBody)),
        (&[(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")], 200, M::Head, strict, Err(E::FramingConflict)),
        (&[(b"Content-Length", b"10")], 200, M::Connect, strict, Ok(F::NoBody)),
        (&[(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")], 200, M::Connect, strict, Err(E::FramingConflict)),
    ];
    for &(hdrs, code, method, cfg, exp) in bodyless_cases {
        assert_eq!(framing_from_secure_response_headers(hdrs.iter().copied(), 1, code, method, &cfg), exp);
        assert_eq!(SecureBodyDecoder::from_response_headers(hdrs.iter().copied(), 1, code, method, cfg).map(|u| u.framing()), exp);
    }

    let mut dec = SecureBodyDecoder::from_request_headers([(b"Transfer-Encoding".as_slice(), b"gzip, chunked ".as_slice())], 1, stacked).unwrap();
    assert_eq!(drive_uni(&mut dec, b"3\r\nabc\r\n0\r\nX-Ok: 1\r\n\r\n", 3, false).unwrap(), (b"abc".to_vec(), 22, b"X-Ok: 1\r\n".to_vec()));
}
