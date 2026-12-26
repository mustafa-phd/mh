#[path = "../../marbhttp-body/tests/common/test_sink.rs"]
mod test_sink;

#[path = "../../marbhttp-body/tests/common/mod.rs"]
mod common;

use common::*;
use marbhttp_body_secure::*;
use marbhttp_header_secure::{SecureMetadata as SM, SecureOutcome as SO, SecureResponseOutcome as SRO, Span};
use {EncodeError as EE, RequestMethod as M, SecureBodyConfig as C, SecureBodyError as E, SecureFraming as F};

const ALL_FORBIDDEN_STR: &str = "TE Age Via Date Host Vary Range Cookie Expect Pragma Expires Trailer Upgrade Warning If-Match If-Range Location Forwarded Connection Keep-Alive Set-Cookie Retry-After Content-Type Max-Forwards Authorization Cache-Control Content-Range If-None-Match Content-Length HTTP2-Settings Content-Encoding Content-Location Proxy-Connection WWW-Authenticate If-Modified-Since Transfer-Encoding Proxy-Authenticate Authentication-Info If-Unmodified-Since Proxy-Authorization Proxy-Authentication-Info";
fn all_forbidden() -> impl Iterator<Item = &'static [u8]> {
    ALL_FORBIDDEN_STR.split_whitespace().map(str::as_bytes)
}
fn mk_req(cl: Option<u64>, ch: bool) -> SO {
    SO::_from_meta(0, Span::default(), Span::default(), 1, 0, SM::_new(cl, ch, None, None, false, Default::default()))
}
fn mk_resp(code: u16, cl: Option<u64>, ch: bool) -> SRO {
    SRO::_from_meta(32, 1, code, Span { off: 13, len: 2 }, 1, SM::_new(cl, ch, None, None, false, Default::default()))
}

#[test]
fn policy_precedence_swar_simd_trailers_and_iter() {
    let (c, len, ns, lim) = (C::default(), C::new().with_strict_no_underscores(false), C::new().with_strict_crlf(false), C::new().with_max_trailer_line(8).with_max_trailers(2));
    for_cases!(
        |w: &[u8], cfg, e| { all_err(w, cfg, e); };
        b"0\r\nContent-Length: 5\r\n\r\n", c, E::TrailerFramingHeader; b"0\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n", c, E::TrailerFramingHeader;
        b"0\r\nhOsT: evil\r\n\r\n", c, E::TrailerFramingHeader; b"0\r\nContent_Length: 5\r\n\r\n", c, E::TrailerFramingHeader;
        b"0\r\nContent_Length: 5\r\n\r\n", len, E::TrailerFramingHeader; b"0\r\nH_o_s_t: evil\r\n\r\n", len, E::TrailerFramingHeader;
        b"0\r\nX_Custom: v\r\n\r\n", c, E::TrailerUnderscore; b"0\r\nBad;Name: v\r\n\r\n", c, E::TrailerMalformedName;
        b"0\r\n X-Fold: v\r\n\r\n", c, E::TrailerMalformedName; b"0\r\nX-T: a\x01b\r\n\r\n", c, E::TrailerMalformedValue;
        b"0\r\nX-T: a\x7fb\r\n\r\n", c, E::TrailerMalformedValue; b"0\r\nnocolon\r\n\r\n", c, E::MalformedTrailer;
        b"0\r\n:empty\r\n\r\n", c, E::MalformedTrailer; b"0\r\nX-T: 1234\r\n\r\n", lim, E::MalformedTrailer;
        b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", lim, E::MalformedTrailer; b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", c, E::MalformedChunkExtension;
        b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", C::new().with_max_body(4), E::BodyTooLarge; b"0\r\nBad;Name: val", c, E::Incomplete;
        b"0\r\nX-Checksum: sha256=0123456789abcdef\r\nContent-Length: 5\r\n\r\n", c, E::TrailerFramingHeader;
        b"0\r\nX-Checksum: sha256=0123456789abcdef\r\nX_Custom: 123456789\r\n\r\n", c, E::TrailerUnderscore;
    );
    let (simd_wire, simd_trl) = (b"5\r\nhello\r\n0\r\nX-Checksum: sha256=0123456789abcdef\r\nServer-Timing: db;dur=5\r\n\r\n", b"X-Checksum: sha256=0123456789abcdef\r\nServer-Timing: db;dur=5\r\n");
    let (dec, mut ip, c8k) = (decode_secure_chunked_with_trailers(simd_wire, &c, |_| {}).unwrap(), simd_wire.to_vec(), C::new().with_max_extension(8192).with_max_trailer_line(8192));
    let (ipr, ext_w, trl_l) = (decode_secure_chunked_in_place(&mut ip, &c).unwrap(), [b"5;e=".as_slice(), &[b'x'; 8180], b"\r\nhello\r\n0\r\n\r\n"].concat(), [b"X-Long: ".as_slice(), &[b'v'; 8180], b"\r\n"].concat());
    let (trl_w, lf) = ([b"5\r\nhello\r\n0\r\n".as_slice(), &trl_l, b"\r\n"].concat(), b"5\nhello\n0\nX-T: v\nX-U: w\n\n");
    eq!(
        dec.consumed => simd_wire.len(); dec.trailers => simd_trl.as_slice(); drive_ch(simd_wire, c, usize::MAX).unwrap().2.as_slice() => simd_trl.as_slice();
        ipr.body(&ip) => b"hello".as_slice(); ipr.trailers(&ip) => simd_trl.as_slice(); validate_trailers(simd_trl, &c) => Ok(());
        drive_ch(&ext_w, c8k, 1).unwrap().0 => b"hello".to_vec(); drive_ip(&ext_w, c8k, 1).unwrap().0 => b"hello".to_vec(); drive_ch(&trl_w, c8k, 1).unwrap().2 => trl_l.clone(); drive_ip(&trl_w, c8k, 1).unwrap().2 => trl_l;
        validate_trailers(b"X_Bad;1: v\r\n", &c) => Err(E::TrailerUnderscore); validate_trailers(b"X_Bad;1: v\r\n", &len) => Err(E::TrailerMalformedName);
        drive_ch(lf, ns, 1).unwrap() => (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec());
    );
    assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &len, |_| {}).is_ok() && decode_secure_chunked_with(b"0\r\nX-V: ok\t\x80\xff\r\n\r\n", &c, |_| {}).is_ok());
    for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
        for pos in [0usize, 1, 7, 8, 15, 17, 39] {
            let mut raw = [b"X-Swar: ".as_slice(), &[b'a'; 41], b"\r\n"].concat();
            raw[8 + pos] = ctrl;
            eq!(validate_trailers(&raw, &c) => Err(E::TrailerMalformedValue); SecureTrailerIter::new(&raw, c).next().unwrap() => Err(E::TrailerMalformedValue));
        }
    }
    [1usize, 128, 256, 257].into_iter().for_each(|n| assert_eq!(validate_trailers(&[vec![b'X'; n].as_slice(), b": v\r\n"].concat(), &c), if n <= 256 { Ok(()) } else { Err(E::TrailerMalformedName) }));
    assert_iter_fold_parity(&[(b"".as_slice(), c), (b"grpc-status:\t 0 \r\nX-Ok:  v \t\r\n", c), (b"X-A: 1\r\nHost: bad\r\nX-C: 3\r\n", c), (b"X_Ok:  1 \r\n", len)]);
}

#[test]
fn rfc9110_6_5_1_forbidden_trailers_and_checked_outbound_encoders() {
    let (strict, lenient, mut enc_buf) = (C::default(), C::new().with_strict_no_underscores(false), [0u8; 128]);
    assert_eq!(all_forbidden().count(), 41);
    for hdr in all_forbidden() {
        let (raw, lower): (Vec<u8>, Vec<u8>) = ([hdr, b": val\r\n"].concat(), hdr.iter().map(u8::to_ascii_lowercase).collect());
        let obf: Vec<u8> = hdr.iter().map(|&b| if b == b'-' { b'_' } else { b.to_ascii_lowercase() }).collect();
        all_err(&[b"0\r\n".as_slice(), &raw, b"\r\n"].concat(), strict, E::TrailerFramingHeader);
        all_err(&[b"0\r\n".as_slice(), &obf, b": val\r\n\r\n"].concat(), lenient, E::TrailerFramingHeader);
        let mut sink = SliceSink::new(&mut enc_buf);
        eq!(
            validate_trailers(&raw, &strict) => Err(E::TrailerFramingHeader); SecureTrailerIter::new(&raw, strict).next().unwrap() => Err(E::TrailerFramingHeader);
            validate_trailers(&[lower.as_slice(), b": v\r\n"].concat(), &strict) => Err(E::TrailerFramingHeader);
            encode_chunk_end_with_trailers([(hdr, b"val".as_slice())], &mut sink) => Err(EE::ForbiddenTrailer); sink.len() => 0;
            encode_chunk_end_with_trailers_config([(obf.as_slice(), b"val".as_slice())], &lenient, Some(&[obf.as_slice()]), &mut sink) => Err(EE::ForbiddenTrailer); sink.len() => 0;
        );
    }
    for obf in "A_u_t_h_o_r_i_z_a_t_i_o_n C_o_o_k_i_e R_a_n_g_e S_e_t_-_C_o_o_k_i_e T_r_a_i_l_e_r".split_whitespace().map(str::as_bytes) {
        eq!(validate_trailers(&[obf, b": evil\r\n"].concat(), &lenient) => Err(E::TrailerFramingHeader); encode_chunk_end_with_trailers_config([(obf, b"evil".as_slice())], &lenient, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer));
    }
    [b"X-Checksum: sha256=abc\r\n".as_slice(), b"Server-Timing: db;dur=5\r\n", b"grpc-status: 0\r\n", b"ETag: \"v1\"\r\n", b"Digest: sha-256=xyz\r\n"]
        .into_iter()
        .for_each(|t| assert_eq!(validate_trailers(t, &strict), Ok(())));
    "Content-Digest Repr-Digest Cache-Status X-Checksum Server-Timing".split_whitespace().map(str::as_bytes).for_each(|a| {
        let w = [b"0\r\n".as_slice(), a, b": ok\r\n\r\n"].concat();
        assert_eq!(decode_secure_chunked_with(&w, &strict, |_| {}), Ok(w.len()));
    });
    static ALLOW: &[&[u8]] = &[b"X-Digest", b"Server-Timing", b"Content-Length"];
    let (mut stack, mut enc) = ([0u8; 128], ChunkedEncoder::new().with_trailer_allowlist(ALLOW));
    let mut sink = SliceSink::new(&mut stack);
    assert_eq!(enc.write_chunk(b"hello", &mut sink), Ok(10));
    [b"Content-Length".as_slice(), b"X-Other", b"X_Digest"].into_iter().for_each(|b| assert_eq!(enc.finish_with_trailers([(b, b"1".as_slice())], &mut sink), Err(EE::ForbiddenTrailer)));
    assert!(!enc.is_finished() && enc.finish_with_trailers([(b"x-digest".as_slice(), b"sha256=ok".as_slice())], &mut sink) == Ok(26) && enc.is_finished() && enc.total_payload() == 5 && enc.wire_written() == 36);
    assert_eq!(drive_ch(sink.as_slice(), strict, 7).unwrap(), (b"hello".to_vec(), 36, b"x-digest: sha256=ok\r\n".to_vec()));

    let (mut be, mut senc, mut sbe) = (BodyEncoder::with_config(F::Chunked, strict.with_max_trailers(1)).with_trailer_allowlist(ALLOW), ChunkedEncoder::new(), BodyEncoder::for_response(1, 200, M::Other, None).unwrap());
    sink.clear();
    let svf = senc.frame_final_chunk(b"hi").unwrap();
    eq!(
        be.write(b"ok", &mut sink) => Ok(7); be.finish_with_trailers([(b"X-Digest".as_slice(), b"a".as_slice()), (b"Server-Timing".as_slice(), b"b".as_slice())], &mut sink) => Err(EE::ForbiddenTrailer);
        be.finish_with_allowed_trailers([(b"X-Dyn".as_slice(), b"1".as_slice())], &[b"X-Dyn"], &mut sink) => Ok(15); be.is_finished() => true; drive_ch(sink.as_slice(), strict, 5).unwrap().0 => b"ok".to_vec();
        svf.slices() => [b"2\r\n".as_slice(), b"hi", b"\r\n0\r\n\r\n"]; svf.is_final() => true; senc.is_finished() => true;
        sbe.framing() => F::Chunked; sbe.frame_chunk(b"a").unwrap().slices() => [b"1\r\n".as_slice(), b"a", b"\r\n"]; sbe.frame_final_chunk(b"b").unwrap().slices() => [b"1\r\n".as_slice(), b"b", b"\r\n0\r\n\r\n"]; sbe.is_finished() => true;
        BodyEncoder::for_response(0, 200, M::Other, None).unwrap().framing() => F::CloseDelimited; BodyEncoder::for_request(0, None, true).map(|e| e.framing()) => Err(EE::InvalidFraming);
        BodyEncoder::for_request_with_config(1, Some(3), false, strict).unwrap().framing() => F::ContentLength(3);
    );
}

#[test]
fn framing_cwe444_bodyless_limits_and_bounds() {
    let (c, rc, strict, stacked, lenient) = (C::default(), C::new().with_max_body(32).with_strict_no_underscores(true), C::new(), C::new().with_allow_te_list(true), C::new().with_strict_no_underscores(false));
    let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
    let exp = (b"hello0123456789abcdef!".to_vec(), ch_w.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".to_vec());
    for win in [1usize, 3, 7, 17] {
        eq!(drive_ch(ch_w, c, win).unwrap() => exp.clone(); drive_ip(ch_w, c, win).unwrap() => exp.clone(); drive_uni(&mut SecureBodyDecoder::new(F::Chunked, c).unwrap(), ch_w, win, false).unwrap() => exp.clone());
    }
    let abusive_150: Vec<u8> = (0..150).flat_map(|_| [b"1;".as_slice(), &[b'e'; 1023], b"\r\nX\r\n"].concat()).chain(*b"0\r\n\r\n").collect();
    let cl33 = [(b"Content-Length".as_slice(), b"33".as_slice())];
    eq!(
        decode_secure_chunked_with(&abusive_150, &c, |_| {}) => Err(E::MalformedChunkExtension);
        decode_secure_chunked_with(&abusive_150, &c.with_max_total_ext_bytes(usize::MAX).with_max_total_trailer_bytes(usize::MAX), |_| {}) => Err(E::OverheadTooLarge);
        framing_from_secure_headers(cl33, 1, F::NoBody, &rc) => Err(E::BodyTooLarge); framing_from_secure_request_headers(cl33, 1, &rc) => Err(E::BodyTooLarge);
        framing_from_secure_response_headers(cl33, 1, 200, M::Other, &rc) => Err(E::BodyTooLarge); framing_from_secure_response_headers(cl33, 1, 200, M::Head, &rc) => Ok(F::NoBody);
        framing_from_secure_response_headers(cl33, 1, 304, M::Other, &rc) => Ok(F::NoBody);
    );
    for_cases!(
        |code, cl, ch, m, expected| { eq!(framing_from_secure_response(cl, ch, code, m) => expected; framing_from_secure_response_outcome(&mk_resp(code, cl, ch), m) => expected; SecureBodyDecoder::from_secure_response_outcome(&mk_resp(code, cl, ch), m, rc).map(|d| d.framing()) => expected); };
        100, None, false, M::Other, Ok(F::NoBody); 100, Some(5), false, M::Other, Err(E::FramingConflict); 100, None, true, M::Other, Err(E::FramingConflict); 100, Some(5), true, M::Other, Err(E::FramingConflict);
        204, None, false, M::Other, Ok(F::NoBody); 204, Some(5), false, M::Other, Err(E::FramingConflict); 204, None, true, M::Other, Err(E::FramingConflict); 204, Some(5), true, M::Other, Err(E::FramingConflict);
        304, Some(5), false, M::Other, Ok(F::NoBody); 304, None, true, M::Other, Err(E::FramingConflict); 304, Some(5), true, M::Other, Err(E::FramingConflict); 200, Some(9), false, M::Head, Ok(F::NoBody);
        200, Some(9), true, M::Head, Err(E::FramingConflict); 200, Some(9), false, M::Connect, Err(E::FramingConflict); 200, None, false, M::Connect, Ok(F::NoBody); 200, Some(9), true, M::Connect, Err(E::FramingConflict);
        407, Some(15), false, M::Connect, Ok(F::ContentLength(15)); 200, None, true, M::Other, Ok(F::Chunked); 200, None, false, M::Other, Ok(F::CloseDelimited); 200, Some(5), true, M::Other, Err(E::FramingConflict);
    );
    let check5 = |hdrs: &[(&[u8], &[u8])], ver: u8, code: u16, method: M, cfg: C| {
        eq!(
            framing_from_secure_headers(hdrs.iter().copied(), ver, F::NoBody, &cfg).unwrap_err() => E::FramingConflict; framing_from_secure_request_headers(hdrs.iter().copied(), ver, &cfg).unwrap_err() => E::FramingConflict;
            framing_from_secure_response_headers(hdrs.iter().copied(), ver, code, method, &cfg).unwrap_err() => E::FramingConflict;
            SecureBodyDecoder::from_request_headers(hdrs.iter().copied(), ver, cfg).unwrap_err() => E::FramingConflict; SecureBodyDecoder::from_response_headers(hdrs.iter().copied(), ver, code, method, cfg).unwrap_err() => E::FramingConflict;
        );
    };
    "Content_Length Transfer_Encoding H_o_s_t C_o_n_n_e_c_t_i_o_n U_p_g_r_a_d_e Http2_Settings C_o_n_t_e_n_t_-_L_e_n_g_t_h".split_whitespace().map(str::as_bytes).for_each(|obf| {
        [(200, M::Other, strict), (204, M::Other, lenient), (200, M::Head, lenient)].into_iter().for_each(|(code, m, cfg)| check5(&[(obf, b"5")], 1, code, m, cfg));
    });
    for_cases!(
        |k: &[u8], v: &[u8]| { check5(&[(k, v)], 1, 200, M::Other, strict); };
        b"X_Custom", b"1"; b"", b"1"; b"Bad Name", b"1"; b"X-Val", b"abc\x00def"; b"X-Val", b"abc\r\nInject: 1";
        b"Connection", b"keep-alive, content-length"; b"Connection", b"transfer-encoding"; b"Connection", b"host";
    );
    let req = |h: &[(&[u8], &[u8])], v, cfg: &C| framing_from_secure_request_headers(h.iter().copied(), v, cfg);
    let resp = |h: &[(&[u8], &[u8])], code, m, cfg: &C| framing_from_secure_response_headers(h.iter().copied(), 1, code, m, cfg);
    eq!(
        req(&[(b"Host", b"a.com"), (b"Host", b"b.com")], 1, &strict) => Err(E::FramingConflict); req(&[(b"Host", b"a.com"), (b"X_Custom", b"1")], 1, &lenient) => Ok(F::NoBody);
        req(&[(b"Host", b"a.com"), (b"X-Very-Long-Header_Name", b"1")], 1, &strict) => Err(E::FramingConflict); req(&[(b"Host", b"a.com"), (b"X-Very-Long-Header_Name", b"1")], 1, &lenient) => Ok(F::NoBody);
        req(&[(b"X-No-Host", b"1")], 1, &strict) => Err(E::FramingConflict); req(&[(b"X-No-Host", b"1")], 0, &strict) => Ok(F::NoBody);
        req(&[(b"Host", b"bad host")], 1, &strict) => Err(E::FramingConflict); req(&[(b"Connection", b"keep-alive\x00")], 1, &strict) => Err(E::FramingConflict);
        resp(&[(b"Host", b"a.com"), (b"Host", b"b.com")], 200, M::Other, &strict) => Ok(F::CloseDelimited); resp(&[(b"Host", b"bad\x00val")], 200, M::Other, &strict) => Err(E::FramingConflict);
        req(&[(&[b'a'; 257], b"1")], 1, &strict) => Err(E::FramingConflict); req(&[(b"X-Big", &vec![b'v'; 65_537])], 1, &strict) => Err(E::FramingConflict);
        req(&[(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"abc")], 1, &strict) => Err(E::MalformedContentLength); req(&[(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"33")], 1, &rc) => Err(E::BodyTooLarge);
    );
    for_cases!(
        |hdrs: &[(&[u8], &[u8])]| { assert_eq!(req(hdrs, 1, &strict), Ok(F::NoBody)); };
        &[(b"Host", b"a.com"), (b"X.1", b"v"), (b"X-Foo.Bar", b"v"), (b"!#$%&'*+-.^`|~0123", b"v")]; &[(b"Host", b"api.example.com:443"), (b"Connection", b"keep-alive")];
        &[(b"Host", b"a.com"), (b"Connection", b"close"), (b"X-Ok", b"1")]; &[(b"Host", b"a.com"), (b"Connection", b"upgrade"), (b"X-Ok", b"1")]; &[(b"Host", b"a.com"), (b"Connection", b"close, X-Custom")];
    );
    [b"a,b".as_slice(), b"X-Foo,Bar", b"X-Foo-Bar-Baz,Qux", b"X-High\x80Name", b"X-Very-Long-Bad\x80Name"].into_iter().for_each(|n| assert_eq!(req(&[(n, b"1")], 1, &strict), Err(E::FramingConflict)));
    check5(&[], 2, 200, M::Other, strict);
    for_cases!(
        |hdrs: &[(&[u8], &[u8])], code, method, cfg, exp| { eq!(resp(hdrs, code, method, &cfg) => exp; SecureBodyDecoder::from_response_headers(hdrs.iter().copied(), 1, code, method, cfg).map(|u| u.framing()) => exp); };
        &[], 100, M::Other, strict, Ok(F::NoBody); &[(b"Content-Length", b"5")], 100, M::Other, strict, Err(E::FramingConflict);
        &[(b"Transfer-Encoding", b"chunked")], 199, M::Other, strict, Err(E::FramingConflict); &[(b"Content-Length", b"0")], 204, M::Other, strict, Err(E::FramingConflict);
        &[(b"Transfer-Encoding", b"gzip, chunked")], 204, M::Other, stacked, Err(E::FramingConflict); &[(b"Content-Length", b"10")], 304, M::Other, strict, Ok(F::NoBody);
        &[(b"Transfer-Encoding", b"chunked")], 304, M::Other, strict, Err(E::FramingConflict); &[(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")], 200, M::Head, strict, Err(E::FramingConflict);
        &[(b"Transfer-Encoding", b"gzip, chunked")], 200, M::Head, stacked, Ok(F::NoBody);
    );
    let (mut d, mut body, mut trls, sw) = (SecureBodyDecoder::from_secure_outcome(&mk_req(None, true), rc).unwrap(), Vec::new(), Vec::new(), b"4\r\ntest\r\n0\r\n!#$%&'*+-.^`|~: \tok\x80\xff \r\nX-2: v\r\n\r\n");
    let (mut cl, mut cd) = (SecureClDecoder::new(5, rc).unwrap(), SecureCloseDelimitedDecoder::new(rc));
    eq!(
        framing_from_secure_outcome(&mk_req(Some(7), true)) => Err(E::FramingConflict); d.step(b"0\r\nX_Bad: 1\r\n\r\n") => Err(E::TrailerUnderscore); d.is_errored() => true; d.can_keep_alive() => false;
        d.reset(F::Chunked) => Ok(()); d.is_errored() => false; d.drain(b"2\r\nhi\r\n0\r\nX-Ok: 1\r\n\r\nNEXT", 32) => Ok(DrainStep::Done { consumed: 21 }); d.can_keep_alive() => true;
        d.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); d.framing() => F::ContentLength(0); d.is_done() => false; d.is_errored() => true; d.can_keep_alive() => false;
        decode_secure_chunked_with_trailer_cb(sw, &c, |s| body.extend_from_slice(s), |t| trls.push(t)) => Ok(sw.len()); body.as_slice() => b"test".as_slice();
        trls => vec![Trailer { name: b"!#$%&'*+-.^`|~", value: b"ok\x80\xff" }, Trailer { name: b"X-2", value: b"v" }]; decode_secure_cl(b"hello!", 5, &rc) => Ok(b"hello".as_slice());
        cl.step(b"ab") => Ok(Step::Data { data: b"ab", consumed: 2 }); cd.step(b"xyz") => Ok(Step::Data { data: b"xyz", consumed: 3 }); cl.wire_read() => 2; cd.wire_read() => 3;
    );
    for_cases!(
        |e: E| { assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}")); };
        E::Incomplete; E::BodyTooLarge; E::MalformedChunkSize; E::ChunkSizeOverflow; E::MalformedChunkExtension; E::MissingChunkTerminator; E::MalformedTrailer;
        E::TrailerFramingHeader; E::TrailerUnderscore; E::TrailerMalformedName; E::TrailerMalformedValue; E::FramingConflict; E::MalformedContentLength; E::OverheadTooLarge;
    );
    assert!(core::mem::size_of::<SecureChunkedDecoder>() <= 104 && core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104 && core::mem::size_of::<SecureBodyDecoder>() < 144);
}

#[test]
fn followup_security_hardening_and_edges() {
    let (strict, lenient, mut scratch) = (C::new(), C::new().with_strict_no_underscores(false), [0u8; 512]);
    for name in "Content__Length C_o_n_t_e_n_t_L_e_n_g_t_h __________________Content_Length T_r_a_n_s_f_e_r_-_E_n_c_o_d_i_n_g H_o_s_t".split_whitespace().map(str::as_bytes) {
        let wire = [b"0\r\n".as_slice(), name, b": 5\r\n\r\n"].concat();
        eq!(
            framing_from_secure_headers([(name, b"5".as_slice())], 1, F::NoBody, &lenient) => Err(E::FramingConflict); framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (name, b"5")], 1, &lenient) => Err(E::FramingConflict);
            decode_secure_chunked_with(&wire, &lenient, |_| {}) => Err(E::TrailerFramingHeader); validate_trailers(&wire[3..wire.len() - 2], &lenient) => Err(E::TrailerFramingHeader);
            encode_chunk_end_with_trailers_config([(name, b"5".as_slice())], &lenient, None, &mut SliceSink::new(&mut scratch)) => Err(EE::ForbiddenTrailer);
        );
    }
    for bad_conn in "content_length transfer_encoding h_o_s_t __________________Content_Length".split_whitespace().map(str::as_bytes) {
        for cfg in [&strict, &lenient] {
            eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", bad_conn)], 1, cfg) => Err(E::FramingConflict); framing_from_secure_response_headers([(b"Connection".as_slice(), bad_conn)], 1, 200, M::Other, cfg) => Err(E::FramingConflict));
        }
    }
    for obf in "R_e_t_r_y_A_f_t_e_r __________________Location C_o_n_t_e_n_t_L_o_c_a_t_i_o_n".split_whitespace().map(str::as_bytes) {
        eq!(decode_secure_chunked_with(&[b"0\r\n".as_slice(), obf, b": 1\r\n\r\n"].concat(), &lenient, |_| {}) => Err(E::TrailerFramingHeader); encode_chunk_end_with_trailers_config([(obf, b"1".as_slice())], &lenient, None, &mut SliceSink::new(&mut scratch)) => Err(EE::ForbiddenTrailer));
    }
    let empty_pairs: [(&[u8], &[u8]); 0] = [];
    assert_eq!(framing_from_secure_response_headers(empty_pairs, 1, 200, M::Connect, &strict), Ok(F::NoBody));
    for bad in [&[(b"Content-Length".as_slice(), b"0".as_slice())][..], &[(b"Transfer-Encoding", b"chunked")]] {
        eq!(framing_from_secure_response_headers(bad.iter().copied(), 1, 200, M::Connect, &strict) => Err(E::FramingConflict); framing_from_secure_response_headers(bad.iter().copied(), 1, 201, M::Connect, &strict) => Err(E::FramingConflict));
    }
    [0u16, 99, 1000].into_iter().for_each(|c| assert_eq!(framing_from_secure_response_headers(empty_pairs, 1, c, M::Other, &strict), Err(E::FramingConflict)));
    let (v280, mut sbuf, mut small) = (vec![b'z'; 280], SliceSink::new(&mut scratch), [0u8; 200]);
    sbuf.try_extend_from_slice(b"PRE").unwrap();
    let mut ss = SliceSink::new(&mut small);
    ss.try_extend_from_slice(b"P:").unwrap();
    let mut w33 = b"1\r\na\r\n0\r\n".to_vec();
    (0..32).for_each(|i| w33.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes()));
    let mut w33_ok = w33.clone();
    w33_ok.extend_from_slice(b"X-H32: v\r\n\r\n");
    w33.extend_from_slice(b"Location: /x\r\n\r\n");
    let z = C::new().with_max_body(0).with_max_trailers(0).with_max_trailer_line(0);
    eq!(
        encode_chunk_end_with_trailers([(b"X-Ok".as_slice(), v280.as_slice()), (b"Age", b"1")], &mut sbuf) => Err(EE::ForbiddenTrailer); sbuf.as_slice() => b"PRE".as_slice();
        encode_chunk_end_with_trailers([(b"X-Ok".as_slice(), v280.as_slice())], &mut ss) => Err(EE::SinkOverflow); ss.as_slice() => b"P:".as_slice();
        decode_secure_chunked_with(&w33_ok, &strict, |_| {}) => Ok(w33_ok.len()); decode_secure_chunked_with(&w33, &strict, |_| {}) => Err(E::TrailerFramingHeader);
        decode_secure_chunked_in_place(&mut w33.clone(), &strict) => Err(E::TrailerFramingHeader); decode_secure_chunked_with(b"0\r\n\r\n", &z, |_| {}) => Ok(5);
        decode_secure_chunked_with(b"1\r\na\r\n0\r\n\r\n", &z, |_| {}) => Err(E::BodyTooLarge); decode_secure_chunked_with(b"0\r\nX-A: 1\r\n\r\n", &z, |_| {}) => Err(E::MalformedTrailer);
    );
    assert!(core::mem::size_of::<SecureBodyEncoder>() <= core::mem::size_of::<SecureChunkedEncoder>() + 16);
}

#[test]
fn secure_chunked_pull_fast_path_datacrlf_terminal_and_overhead_boundaries() {
    let cfg = C::new();
    for use_bd in [false, true] {
        let (mut cd, mut bd) = (SecureChunkedDecoder::new(cfg), SecureBodyDecoder::new(F::Chunked, cfg).unwrap());
        macro_rules! do_step {
            ($buf:expr) => {
                if use_bd {
                    bd.step($buf)
                } else {
                    cd.step($buf)
                }
            };
        }
        eq!(
            do_step!(b"5\r\nhello") => Ok(Step::Data { data: b"hello", consumed: 8 }); do_step!(b"\r\n5\r\nworld") => Ok(Step::Data { data: b"world", consumed: 10 });
            do_step!(b"\r\n0\r\n\r\nNEXT") => Ok(Step::End { trailers: &[], consumed: 7 });
            if use_bd { (bd.is_done(), bd.total_decoded(), bd.wire_read()) } else { (cd.is_done(), cd.total_decoded(), cd.wire_read()) } => (true, 10, 25);
        );
        cd.reset();
        bd.reset(F::Chunked).unwrap();
        assert_eq!(do_step!(b"0;ext=ok\r\nX-Digest: sha256\r\n\r\n"), Ok(Step::End { trailers: b"X-Digest: sha256\r\n", consumed: 30 }));
        cd.reset();
        bd.reset(F::Chunked).unwrap();
        assert!(do_step!(b"0\r\nContent-Length: 5\r\n\r\n") == Err(E::TrailerFramingHeader) && (!use_bd || bd.is_errored()));
    }
    let mut d = SecureChunkedDecoder::new(cfg);
    (0..20_478).for_each(|_| assert_eq!(d.step(b"1\r\na\r\n"), Ok(Step::Data { data: b"a", consumed: 6 })));
    eq!(d.step(b"1\r\na") => Ok(Step::Data { data: b"a", consumed: 4 }); d.step(b"\r\n0\r\n\r\n") => Err(E::OverheadTooLarge));
}

#[test]
fn cycle16_wave2_secure_hardening_latching_and_o1_obfuscated_lookup() {
    let (strict, lenient) = (C::new(), C::new().with_strict_no_underscores(false));
    for n in [31usize, 32, 33, 64, 65] {
        let mut wire = b"1\r\na\r\n0\r\n".to_vec();
        (0..n).for_each(|i| wire.extend_from_slice(format!("X-S{i}: v{i}\r\n").as_bytes()));
        wire.extend_from_slice(b"\r\n");
        let mut seen = 0usize;
        eq!(decode_secure_chunked_with_trailer_cb(&wire, &strict.with_max_trailers(n * 20), |_| {}, |_| seen += 1) => Ok(wire.len()); seen => n);
    }
    let mut bad65 = b"1\r\na\r\n0\r\n".to_vec();
    (0..64).for_each(|i| bad65.extend_from_slice(format!("X-S{i}: v\r\n").as_bytes()));
    bad65.extend_from_slice(b"Authorization: Bearer x\r\n\r\n");
    assert_eq!(decode_secure_chunked_with(&bad65, &strict.with_max_trailers(4096), |_| {}), Err(E::TrailerFramingHeader));
    for_cases!(
        |wire: &[u8], expected| { assert_latch_err(strict, wire, expected); };
        b"0\r\nHost: evil\r\n\r\n", E::TrailerFramingHeader; b"0\r\nX_Under: 1\r\n\r\n", E::TrailerUnderscore; b"0\r\nBad;Name: 1\r\n\r\n", E::TrailerMalformedName;
        b"0\r\nX-Val: a\x01b\r\n\r\n", E::TrailerMalformedValue; b"0\r\nnocolon\r\n\r\n", E::MalformedTrailer; b"Z\r\n", E::MalformedChunkSize; b"5\r\nhelloXX", E::MissingChunkTerminator;
    );
    assert_eof_latch(strict, b"5\r\nhel");
    for name in all_forbidden() {
        let mut sc = vec![b'_'];
        name.iter().for_each(|&b| sc.extend_from_slice(&[b, b'_']));
        assert_eq!(validate_trailers(&[sc.as_slice(), b": v\r\n"].concat(), &lenient), Err(E::TrailerFramingHeader));
    }
    let empty_hdrs: [(&[u8], &[u8]); 0] = [];
    let (d101, d_conn) = (SecureBodyDecoder::from_response_headers(empty_hdrs, 1, 101, M::Other, strict).unwrap(), SecureBodyDecoder::from_response_headers(empty_hdrs, 1, 200, M::Connect, strict).unwrap());
    let wire = b"3\r\nabc\r\n0\r\nContent-Digest: sha-256=:ok:\r\n\r\n";
    let (body, pos, trls) = drive_trl(&mut SecureBodyDecoder::new(F::Chunked, strict).unwrap(), wire, 4, |d, b, cb| d.step_with_trailers(b, cb));
    eq!(
        framing_from_secure_headers([(b"C_o_o_k_i_e".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient) => Ok(F::NoBody);
        framing_from_secure_headers([(b"___".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient) => Ok(F::NoBody);
        validate_trailers(b"___: 1\r\n", &lenient) => Ok(()); validate_trailers(b"X_Very_Long_Custom_Trailer_Name_Exceeding_24_Chars: 1\r\n", &lenient) => Ok(());
        d101.framing() => F::NoBody; d101.can_keep_alive() => false; d_conn.framing() => F::NoBody; d_conn.can_keep_alive() => false;
        pos => wire.len(); body.as_slice() => b"abc".as_slice(); trls => vec![(b"Content-Digest".to_vec(), b"sha-256=:ok:".to_vec())];
    );
}

#[test]
fn unified_request_method_into_header_pair_secure_framing_and_non_chunked_trailers() {
    struct CustomHeader<'a>(&'a str, &'a [u8]);
    impl<'a> IntoHeaderPair<'a> for &CustomHeader<'a> {
        fn into_header_pair(self) -> (&'a [u8], &'a [u8]) {
            (self.0.as_bytes(), self.1)
        }
    }
    fn assert_same_type<T>(_: T, _: T) {}
    assert_same_type(RequestMethod::Head, marbhttp_header_secure::binary_http::RequestMethod::Head);
    let (cfg, custom_req, pair_req) = (C::new(), [CustomHeader("Host", b"example.com"), CustomHeader("Content-Length", b"9")], [(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length", b"9")]);
    eq!(
        framing_from_secure_headers(&custom_req, 1, F::NoBody, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_headers(pair_req, 1, F::NoBody, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_request_headers(&custom_req, 1, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_request_headers(pair_req, 1, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_response_headers(&custom_req, 1, 200, M::Other, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_response_headers(pair_req, 1, 200, M::Other, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_response_headers(&custom_req, 1, 200, M::Head, &cfg) => Ok(F::NoBody);
    );
    let (mut raw, empty_trl) = ([0u8; 64], [(&b""[..], &b""[..]); 0]);
    let mut sink = SliceSink::new(&mut raw);
    for framing in [F::NoBody, F::ContentLength(0), F::CloseDelimited] {
        let mut be = SecureBodyEncoder::new(framing);
        eq!(
            be.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], &mut sink) => Err(EE::InvalidFraming);
            be.finish_with_allowed_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], &[b"X-Digest"], &mut sink) => Err(EE::InvalidFraming);
            be.is_finished() => false; be.finish_with_trailers(empty_trl, &mut sink) => Ok(0); be.is_finished() => true;
        );
    }
}

#[test]
fn configurable_max_trailer_name_and_exact_max_trailer_line_crlf() {
    assert_eq!(C::new().max_trailer_name, 256);
    let (small_name, ok8, bad9, mut enc_buf) = (C::new().with_max_trailer_name(8), b"0\r\nX-Name08: 012345678901234567890123\r\n\r\n", b"0\r\nX-Name009: 012345678901234567890123\r\n\r\n", [0u8; 512]);
    let (big_name, zero_name, n300, n301) = (C::new().with_max_trailer_name(300), C::new().with_max_trailer_name(0), vec![b'X'; 300], vec![b'X'; 301]);
    let (w300, w301) = ([b"0\r\n".as_slice(), &n300, b": v\r\n\r\n"].concat(), [b"0\r\n".as_slice(), &n301, b": v\r\n\r\n"].concat());
    all_err(bad9, small_name, E::TrailerMalformedName);
    all_err(&w301, big_name, E::TrailerMalformedName);
    all_err(b"0\r\nX: v\r\n\r\n", zero_name, E::TrailerMalformedName);
    let (lim8, lim7, lim6, line35_wire, mut seen_cb, lf9) = (
        C::new().with_max_trailer_line(8),
        C::new().with_max_trailer_line(7),
        C::new().with_max_trailer_line(6),
        b"0\r\nX-Exact-Line: 0123456789012345678\r\n\r\n",
        0usize,
        C::new().with_strict_crlf(false).with_max_trailer_line(9),
    );
    eq!(
        decode_secure_chunked_with(ok8, &small_name, |_| {}) => Ok(ok8.len()); validate_trailers(&ok8[3..ok8.len() - 2], &small_name) => Ok(());
        drive_ch(ok8, small_name, 5).unwrap().1 => ok8.len(); drive_ip(ok8, small_name, 5).unwrap().1 => ok8.len();
        validate_trailers(&bad9[3..bad9.len() - 2], &small_name) => Err(E::TrailerMalformedName); SecureTrailerIter::new(&bad9[3..bad9.len() - 2], small_name).next() => Some(Err(E::TrailerMalformedName));
        encode_chunk_end_with_trailers_config([(b"X-Name08".as_slice(), b"v".as_slice())], &small_name, None, &mut SliceSink::new(&mut enc_buf)).is_ok() => true;
        encode_chunk_end_with_trailers_config([(b"X-Name009".as_slice(), b"v".as_slice())], &small_name, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::InvalidTrailerName);
        ChunkedEncoder::with_config(small_name).finish_with_trailers([(b"X-Name009".as_slice(), b"v".as_slice())], &mut SliceSink::new(&mut enc_buf)) => Err(EE::InvalidTrailerName);
        framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Name08", b"1")], 1, &small_name) => Ok(F::NoBody);
        framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Name009", b"1")], 1, &small_name) => Err(E::FramingConflict);
        decode_secure_chunked_with(&w300, &big_name, |_| {}) => Ok(w300.len()); validate_trailers(&w300[3..w300.len() - 2], &big_name) => Ok(()); drive_ch(&w300, big_name, 17).unwrap().1 => w300.len();
        encode_chunk_end_with_trailers_config([(n300.as_slice(), b"v".as_slice())], &big_name, None, &mut SliceSink::new(&mut enc_buf)).is_ok() => true;
        encode_chunk_end_with_trailers_config([(n301.as_slice(), b"v".as_slice())], &big_name, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::InvalidTrailerName);
        encode_chunk_end_with_trailers_config([(b"X".as_slice(), b"v".as_slice())], &zero_name, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::InvalidTrailerName);
        decode_secure_chunked_with(line35_wire, &C::new().with_max_trailer_line(33), |_| {}) => Ok(line35_wire.len());
        decode_secure_chunked_with_trailer_cb(line35_wire, &C::new().with_max_trailer_line(33), |_| {}, |_| seen_cb += 1) => Ok(line35_wire.len()); seen_cb => 1;
        validate_trailers(b"X-A: 1234\n", &lf9) => Ok(()); validate_trailers(b"X-A: 1234\r\n", &lf9) => Ok(()); validate_trailers(b"X-A: 12345\n", &lf9) => Err(E::MalformedTrailer); validate_trailers(b"X-A: 12345\r\n", &lf9) => Err(E::MalformedTrailer);
    );
    let mut sink = SliceSink::new(&mut enc_buf);
    eq!(
        encode_chunk_end_with_trailers_config([(b"X-A".as_slice(), b"123".as_slice())], &lim8, None, &mut sink) => Ok(15); sink.as_slice() => b"0\r\nX-A: 123\r\n\r\n".as_slice();
        decode_secure_chunked_with(sink.as_slice(), &lim8, |_| {}) => Ok(15); validate_trailers(b"X-A: 123\r\n", &lim8) => Ok(());
        drive_ch(sink.as_slice(), lim8, 1).unwrap().2.as_slice() => b"X-A: 123\r\n".as_slice(); drive_ip(sink.as_slice(), lim8, 1).unwrap().2.as_slice() => b"X-A: 123\r\n".as_slice();
    );
    for tight in [lim7, lim6] {
        all_err(b"0\r\nX-A: 123\r\n\r\n", tight, E::MalformedTrailer);
        eq!(
            encode_chunk_end_with_trailers_config([(b"X-A".as_slice(), b"123".as_slice())], &tight, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer);
            BodyEncoder::with_config(F::Chunked, tight).finish_with_trailers([(b"X-A".as_slice(), b"123".as_slice())], &mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer);
            validate_trailers(b"X-A: 123\r\n", &tight) => Err(E::MalformedTrailer);
        );
    }
    for tight in [32usize, 31] {
        let cfg = C::new().with_max_trailer_line(tight);
        all_err(line35_wire, cfg, E::MalformedTrailer);
        assert_eq!(decode_secure_chunked_with_trailer_cb(line35_wire, &cfg, |_| {}, |_| {}), Err(E::MalformedTrailer));
    }
}

#[test]
fn secure_no_duplicate_trailer_cb_and_combined_ext_budget() {
    let (cfg, wire, mut seen) = (C::new(), overhead_trl_wire(), Vec::new());
    assert_eq!(decode_secure_chunked_with_trailer_cb(&wire, &cfg, |_| {}, |t| seen.push(t.name.to_vec())), Err(E::OverheadTooLarge));
    assert_unique_names(&seen);
    let mut sdec = SecureBodyDecoder::new(Framing::Chunked, cfg).unwrap();
    let (serr, sseen) = drive_trl_err(&mut sdec, &wire, |d, b, cb| d.step_with_trailers(b, cb));
    assert_unique_names(&sseen);
    let (cfg8, ok8) = (C::new().with_max_extension(8), b"5    ;123\r\nhello\r\n0\r\n\r\n");
    eq!(
        serr => E::OverheadTooLarge; sdec.step_with_trailers(b"0\r\n\r\n", |_| panic!("latched error must not invoke callback")) => Err(E::OverheadTooLarge);
        decode_secure_chunked_with(ok8, &cfg8, |_| {}) => Ok(ok8.len()); drive_ch(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice(); drive_ip(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice();
        SecureTrailerIter::new(b"X-Ok: 1\r\nX-Ctl: \x01\r\n", cfg).collect::<Result<Vec<_>, _>>() => Err(E::TrailerMalformedValue);
    );
    all_err(b"5    ;1234\r\nhello\r\n0\r\n\r\n", cfg8, E::MalformedChunkExtension);
    all_err(b"5    ;a\r\nhello\r\n0\r\n\r\n", C::new().with_max_extension(4), E::MalformedChunkExtension);
    all_err(b"1;\r\nX\r\n0\r\n\r\n", C::new().with_max_extension(0), E::MalformedChunkExtension);
    all_err(b"1;a\r\nX\r\n0\r\n\r\n", C::new().with_max_extension(1), E::MalformedChunkExtension);
    for_cases!(
        |raw: &[u8], exp| { assert_eq!(validate_trailers(raw, &cfg), exp); };
        b"", Ok(()); b"X-Very-Long-Trailer-Name-2026: ok\r\nX-Bang!Dot.Star*: ok\r\n", Ok(()); b"X-Short: ok\r\nX-Tail-Ctl: a\x07b\r\n", Err(E::TrailerMalformedValue);
        b"X-Pad-To-Force-32-Byte-Simd: 0123456789abcdef\r\nX-Bad: a\x7fb\r\n", Err(E::TrailerMalformedValue); b"X-Ok: 1\r\nContent-Length: 5\r\n", Err(E::TrailerFramingHeader); b"X-Ok: 1\r\nX_Under: 2\r\n", Err(E::TrailerUnderscore);
    );
}

#[test]
fn cycle20_wave1_secure_budgets_o1_allowlist_size_hint_keepalive_and_resumable() {
    let def = C::new();
    let (ext_ok, ext_bad, cfg_ext) = (b"1;abcd\r\na\r\n1;abcd\r\nb\r\n0\r\n\r\n", b"1;abcd\r\na\r\n1;abcd\r\nb\r\n1;abcd\r\nc\r\n0\r\n\r\n", C::new().with_max_extension(8).with_max_total_ext_bytes(10));
    let (trl_ok, trl_bad, cfg_trl) = (b"0\r\nX-A: 12345\r\nX-B: 67890\r\n\r\n", b"0\r\nX-A: 12345\r\nX-B: 67890\r\nX-C: abcde\r\n\r\n", C::new().with_max_trailer_line(32).with_max_total_trailer_bytes(24));
    all_err(ext_bad, cfg_ext, E::MalformedChunkExtension);
    all_err(trl_bad, cfg_trl, E::MalformedTrailer);
    let allow = TrailerAllowlist::try_from_slice(&[b"ETag".as_slice(), b"X-Digest", b"X-Sig"]).unwrap();
    assert!(allow.contains(b"etag") && allow.contains(b"ETAG") && allow.contains(b"x-digest") && allow.contains(b"X-SIG") && !allow.contains(b"X-Other") && !allow.contains(b"Server"));
    let too_many: Vec<&[u8]> = "X-C01 X-C02 X-C03 X-C04 X-C05 X-C06 X-C07 X-C08 X-C09 X-C10 X-C11 X-C12 X-C13 X-C14 X-C15 X-C16 X-C17".split_whitespace().map(str::as_bytes).collect();
    let (allow_forb, mut enc_buf) = (TrailerAllowlist::try_from_slice(&[b"Content-Length".as_slice(), b"ETag"]).unwrap(), [0u8; 128]);
    let (forb_pair, blocked_pair, over_budget_pairs) = (
        [(b"Content-Length".as_slice(), b"5".as_slice())],
        [(b"X-Blocked".as_slice(), b"1".as_slice())],
        [(b"ETag".as_slice(), b"12".as_slice()), (b"X-Sig".as_slice(), b"ab".as_slice()), (b"X-Digest".as_slice(), b"xyz".as_slice())],
    );
    eq!(
        def.max_total_ext_bytes => 16 * 1024; def.max_total_trailer_bytes => 16 * 1024;
        decode_secure_chunked_with(ext_ok, &cfg_ext, |_| {}) => Ok(ext_ok.len()); decode_secure_chunked_with(trl_ok, &cfg_trl, |_| {}) => Ok(trl_ok.len());
        validate_trailers(&trl_ok[3..trl_ok.len() - 2], &cfg_trl) => Ok(()); validate_trailers(&trl_bad[3..trl_bad.len() - 2], &cfg_trl) => Err(E::MalformedTrailer);
        SecureTrailerIter::new(&trl_bad[3..trl_bad.len() - 2], cfg_trl).collect::<Result<Vec<_>, _>>() => Err(E::MalformedTrailer);
        TrailerAllowlist::try_from_slice(&too_many) => Err(EE::ForbiddenTrailer);
        ChunkedEncoder::with_config(def).finish_with_allowed_trailers([(b"Content-Length".as_slice(), b"5".as_slice())], &[b"Content-Length"], &mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer);
        ChunkedEncoder::with_config(def).with_compiled_allowlist(allow_forb).resumable_trailers(&forb_pair).unwrap().step(&mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer);
        BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow).resumable_trailers(&blocked_pair).unwrap().step(&mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer);
        BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow).resumable_trailers(&over_budget_pairs).unwrap().step(&mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer);
    );
    let ok_pairs = [(b"ETag".as_slice(), b"12".as_slice()), (b"X-Sig".as_slice(), b"ab".as_slice())];
    for sink_cap in [1usize, 4, 16] {
        let (mut senc, mut wire, mut cb) = (BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow), Vec::new(), [0u8; 32]);
        let mut cs = SliceSink::new(&mut cb);
        senc.write(b"hi", &mut cs).unwrap();
        wire.extend_from_slice(cs.as_slice());
        let (mut rt, mut scratch) = (senc.resumable_trailers(&ok_pairs).unwrap(), vec![0u8; sink_cap]);
        while !rt.is_finished() {
            let mut s = SliceSink::new(&mut scratch);
            assert!(rt.step(&mut s).unwrap() > 0);
            wire.extend_from_slice(s.as_slice());
        }
        let mut got = Vec::new();
        eq!(
            senc.is_finished() => true; senc.size_hint().exact() => Some(0); wire.as_slice() => b"2\r\nhi\r\n0\r\nETag: 12\r\nX-Sig: ab\r\n\r\n".as_slice();
            decode_secure_chunked_with_trailer_cb(&wire, &cfg_trl, |_| {}, |t| got.push((t.name.to_vec(), t.value.to_vec()))) => Ok(wire.len());
            got => vec![(b"ETag".to_vec(), b"12".to_vec()), (b"X-Sig".to_vec(), b"ab".to_vec())];
        );
    }
    let s1 = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", b"close")], 1, def).unwrap();
    eq!(
        s1.can_keep_alive() => false; s1.size_hint().exact() => Some(0);
        SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", b"keep-alive")], 0, def).unwrap().can_keep_alive() => true;
        SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice())], 0, def).unwrap().can_keep_alive() => false;
        SecureBodyDecoder::from_response_headers([(b"Connection".as_slice(), b"close".as_slice())], 1, 204, M::Other, def).unwrap().can_keep_alive() => false;
        SecureBodyDecoder::from_response_headers([(b"Connection".as_slice(), b"keep-alive".as_slice())], 0, 204, M::Other, def).unwrap().can_keep_alive() => true;
    );
}

#[test]
fn cycle20_wave4_security_parity_allowlist_overflow_inplace_and_expect100() {
    let (def, lenient) = (C::new(), C::new().with_strict_no_underscores(false));
    for bad in [b"T_E".as_slice(), b"Keep_Alive", b"Proxy_Connection"] {
        eq!(framing_from_secure_request_headers([(bad, b"1".as_slice())], 1, &lenient) => Err(E::FramingConflict); validate_trailers(&[bad, b": 1\r\n"].concat(), &lenient) => Err(E::TrailerFramingHeader));
    }
    const TOO_MANY: &[&[u8]] = &[b"X-A00", b"X-A01", b"X-A02", b"X-A03", b"X-A04", b"X-A05", b"X-A06", b"X-A07", b"X-A08", b"X-A09", b"X-A10", b"X-A11", b"X-A12", b"X-A13", b"X-A14", b"X-A15", b"X-A16"];
    const WITH_ETAG: &[&[u8]] = &[b"ETag", b"X-A00", b"X-A01", b"X-A02", b"X-A03", b"X-A04", b"X-A05", b"X-A06", b"X-A07", b"X-A08", b"X-A09", b"X-A10", b"X-A11", b"X-A12", b"X-A13", b"X-A14", b"X-A15", b"X-A16"];
    let (ov, mut buf, mut buf2) = (TrailerAllowlist::from_slice(WITH_ETAG), [0u8; 64], [0u8; 64]);
    let (pairs, mut s) = ([(b"ETag".as_slice(), b"ok".as_slice()), (b"X-Forbidden".as_slice(), b"no".as_slice())], SliceSink::new(&mut buf));
    let mut rt = ChunkedEncoder::with_config(def).with_compiled_allowlist(TrailerAllowlist::try_from_slice(&[b"ETag".as_slice()]).unwrap()).resumable_trailers(&pairs).unwrap();
    assert!(ov.is_overflowed() && !ov.contains(b"ETag") && !ov.contains(b"X-A00"));
    eq!(
        SecureEncodePolicy::new(def).try_with_trailer_allowlist(TOO_MANY) => Err(EE::ForbiddenTrailer); ChunkedEncoder::with_config(def).try_with_trailer_allowlist(TOO_MANY).map(|_| ()) => Err(EE::ForbiddenTrailer);
        BodyEncoder::with_config(F::Chunked, def).try_with_trailer_allowlist(TOO_MANY).map(|_| ()) => Err(EE::ForbiddenTrailer);
        ChunkedEncoder::with_config(def).with_trailer_allowlist(WITH_ETAG).finish_with_trailers([(b"ETag".as_slice(), b"1".as_slice())], &mut SliceSink::new(&mut buf2)) => Err(EE::ForbiddenTrailer);
        rt.step(&mut s) => Err(EE::ForbiddenTrailer); s.as_slice().len() => 0; rt.wire_written() => 0;
    );
    let (trl_wire, ip_wire) = (b"0\r\nX-A: 1234567890\r\nX-B: 1234567890\r\n\r\n", b"5\r\nhello\r\n0\r\nETag: 1111111111\r\nX-Two: 2222222222\r\n\r\n");
    for win in [1usize, 4, 9, usize::MAX] {
        eq!(drive_ch(trl_wire, C::new().with_max_trailer_line(14), win) => Err(E::MalformedTrailer); drive_ch(trl_wire, C::new().with_max_total_trailer_bytes(30), win) => Err(E::MalformedTrailer));
    }
    eq!(
        drive_ip_trl(ip_wire, def, 20) => (b"hello".to_vec(), ip_wire.len(), vec![(b"ETag".to_vec(), b"1111111111".to_vec()), (b"X-Two".to_vec(), b"2222222222".to_vec())]);
        SecureInPlaceChunkedDecoder::new(def).step_with_trailers(&mut b"0\r\nContent-Length: 1\r\n\r\n".to_vec(), |_| {}) => Err(E::TrailerFramingHeader);
    );
    let mut d = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Content-Length", b"5"), (b"Expect", b"100-Continue")], 1, def).unwrap();
    assert!(d.expects_100_continue() && d.needs_100_continue());
    d.mark_100_continue_sent();
    let mut d2 = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Content-Length", b"5"), (b"Expect", b"100-continue")], 1, def).unwrap();
    eq!(d.expects_100_continue() => true; d.needs_100_continue() => false; d2.step(b"he") => Ok(Step::Data { data: b"he", consumed: 2 }); d2.expects_100_continue() => true; d2.needs_100_continue() => false);
    let mut req100 = mk_req(Some(4), false);
    req100.expect_100_continue = true;
    let (d3, d4) = (
        SecureBodyDecoder::from_secure_outcome(&req100, def).unwrap(),
        SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Content-Length", b"5"), (b"Expect", b"100-continue")], 0, def).unwrap(),
    );
    assert!(d3.expects_100_continue() && d3.needs_100_continue() && !d4.expects_100_continue() && !d4.needs_100_continue());
}

#[test]
fn trailer_allowlist_u128_all_65_known_headers_no_overflow_or_aliasing() {
    assert_eq!(KnownHeader::COUNT, 65);
    assert_eq!(KnownHeader::XForwardedProto.index(), 64);
    for kh in KnownHeader::ALL {
        let via_known = TrailerAllowlist::empty().with_known(kh);
        let via_slice = TrailerAllowlist::try_from_slice(&[kh.as_bytes()]).unwrap();
        eq!(via_known => via_slice; via_known.contains(kh.as_bytes()) => true);
        let upper: Vec<u8> = kh.as_bytes().iter().map(u8::to_ascii_uppercase).collect();
        assert!(via_known.contains(&upper));
        for other in KnownHeader::ALL {
            assert_eq!(via_known.contains(other.as_bytes()), other == kh, "aliasing between {kh} and {other}");
        }
    }
    let xfp = TrailerAllowlist::from_trailer_header(b"X-Forwarded-Proto").unwrap();
    assert!(xfp.contains(b"x-forwarded-proto") && xfp.contains(b"X-FORWARDED-PROTO") && !xfp.contains(b"Host") && !xfp.contains(b"host"));
}

#[test]
fn rfc9110_trailer_header_parsing_and_inbound_chunked_allowlisting() {
    let (cfg, lenient) = (C::new(), C::new().with_strict_no_underscores(false));
    assert!(!format!("{}", E::TrailerNotAllowed).is_empty() && format!("{}", E::TrailerNotAllowed) != format!("{:?}", E::TrailerNotAllowed));

    let empty1 = parse_trailer_header(b"").unwrap();
    let empty2 = TrailerAllowlist::from_trailer_header(b" , \t , ").unwrap();
    eq!(empty1 => empty2; empty1.contains(b"ETag") => false; empty1.contains(b"X-Digest") => false);

    let mut parsed = parse_trailer_header(b"  X-Digest , , \t Server-Timing , ETag , x-digest ").unwrap();
    parsed.extend_from_trailer_header(b"X-Forwarded-Proto, X-Sig").unwrap();
    assert!(
        parsed.contains(b"x-digest")
            && parsed.contains(b"SERVER-TIMING")
            && parsed.contains(b"etag")
            && parsed.contains(b"X-Forwarded-Proto")
            && parsed.contains(b"x-sig")
            && !parsed.contains(b"Host")
            && !parsed.contains(b"X-Other")
    );

    for bad in [b"Bad;Name".as_slice(), b"X-Ok, Bad Name", b"X-Ok, \x01", b"X-Ok, Bad:Name"] {
        assert_eq!(parse_trailer_header(bad), Err(E::TrailerMalformedName));
    }
    for forb in all_forbidden() {
        assert_eq!(parse_trailer_header(forb), Err(E::TrailerFramingHeader));
        let obf: Vec<u8> = forb.iter().map(|&b| if b == b'-' { b'_' } else { b }).collect();
        assert_eq!(parse_trailer_header(&obf), Err(E::TrailerFramingHeader));
    }
    for obf in [b"Content_Length".as_slice(), b"H_o_s_t", b"T_r_a_i_l_e_r"] {
        assert_eq!(parse_trailer_header(obf), Err(E::TrailerFramingHeader));
    }

    let exact16 = b"X-01, X-02, X-03, X-04, X-05, X-06, X-07, X-08, X-09, X-10, X-11, X-12, X-13, X-14, X-15, X-16, x-01, X-16, ETag, X-Forwarded-Proto";
    let mut a16 = parse_trailer_header(exact16).unwrap();
    assert!(a16.contains(b"x-01") && a16.contains(b"X-16") && a16.contains(b"etag") && a16.contains(b"X-Forwarded-Proto"));
    assert_eq!(a16.extend_from_trailer_header(b"X-17"), Err(E::MalformedTrailer));
    assert!(a16.is_overflowed() && !a16.contains(b"X-01") && !a16.contains(b"ETag"));
    assert_eq!(a16.extend_from_trailer_header(b"ETag"), Err(E::MalformedTrailer));

    let acfg = cfg.with_trailer_allowlist(&parsed);
    let ok_wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256=ok\r\nX-Forwarded-Proto: https\r\nETag: \"v1\"\r\n\r\n";
    let ok_trl = b"X-Digest: sha256=ok\r\nX-Forwarded-Proto: https\r\nETag: \"v1\"\r\n";
    let mut cb_trls = Vec::new();
    let mut ip_ok = ok_wire.to_vec();
    let ip_res = acfg.decode_chunked_in_place(&mut ip_ok).unwrap();
    eq!(
        validate_trailers_with_allowlist(ok_trl, &cfg, &parsed) => Ok(()); acfg.validate_trailers(ok_trl) => Ok(());
        acfg.decode_chunked_with(ok_wire, |_| {}) => Ok(ok_wire.len());
        acfg.decode_chunked_with_trailers(ok_wire, |_| {}).unwrap().trailers => ok_trl.as_slice();
        acfg.decode_chunked_with_trailer_cb(ok_wire, |_| {}, |t| cb_trls.push((t.name.to_vec(), t.value.to_vec()))) => Ok(ok_wire.len());
        cb_trls => vec![(b"X-Digest".to_vec(), b"sha256=ok".to_vec()), (b"X-Forwarded-Proto".to_vec(), b"https".to_vec()), (b"ETag".to_vec(), b"\"v1\"".to_vec())];
        ip_res.body(&ip_ok) => b"hello".as_slice(); ip_res.trailers(&ip_ok) => ok_trl.as_slice();
        acfg.trailer_iter(ok_trl).collect::<Result<Vec<_>, _>>().unwrap().len() => 3;
        acfg.trailer_iter(ok_trl).fold(0usize, |acc, r| acc + usize::from(r.is_ok())) => 3;
    );
    let undeclared_wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256=ok\r\nX-Unexpected: 1\r\n\r\n";
    let undeclared_trl = b"X-Digest: sha256=ok\r\nX-Unexpected: 1\r\n";
    for win in [1usize, 7, usize::MAX] {
        eq!(
            drive_ch(ok_wire, acfg, win).unwrap() => (b"hello".to_vec(), ok_wire.len(), ok_trl.to_vec());
            drive_ip(ok_wire, acfg, win).unwrap() => (b"hello".to_vec(), ok_wire.len(), ok_trl.to_vec());
            drive_ch(undeclared_wire, acfg, win) => Err(E::TrailerNotAllowed);
            drive_ip(undeclared_wire, acfg, win) => Err(E::TrailerNotAllowed);
        );
    }
    let mut cd_bad = acfg.chunked_decoder();
    let mut bd_bad = acfg.body_decoder(Framing::Chunked).unwrap();
    let mut ip_bad = acfg.in_place_chunked_decoder();
    eq!(
        validate_trailers_with_allowlist(undeclared_trl, &cfg, &parsed) => Err(E::TrailerNotAllowed);
        acfg.validate_trailers(undeclared_trl) => Err(E::TrailerNotAllowed);
        acfg.trailer_iter(undeclared_trl).collect::<Result<Vec<_>, _>>() => Err(E::TrailerNotAllowed);
        acfg.decode_chunked_with(undeclared_wire, |_| {}) => Err(E::TrailerNotAllowed);
        acfg.decode_chunked_with_trailers(undeclared_wire, |_| {}) => Err(E::TrailerNotAllowed);
        acfg.decode_chunked_with_trailer_cb(undeclared_wire, |_| {}, |_| {}) => Err(E::TrailerNotAllowed);
        acfg.decode_chunked_in_place(&mut undeclared_wire.to_vec()) => Err(E::TrailerNotAllowed);
        cd_bad.step(undeclared_wire) => Ok(Step::Data { data: b"hello", consumed: 10 });
        cd_bad.step(&undeclared_wire[10..]) => Err(E::TrailerNotAllowed);
        cd_bad.step(b"0\r\n\r\n") => Err(E::TrailerNotAllowed);
        bd_bad.step(undeclared_wire) => Ok(Step::Data { data: b"hello", consumed: 10 });
        bd_bad.step(&undeclared_wire[10..]) => Err(E::TrailerNotAllowed);
        bd_bad.is_errored() => true;
        ip_bad.step(&mut undeclared_wire.to_vec()) => Err(E::TrailerNotAllowed);
    );

    // Precedence: forbidden trailer > underscore > malformed value > allowlist; overflowed allowlist fails closed.
    let allow_forb = TrailerAllowlist::try_from_slice(&[b"Content-Length".as_slice(), b"X_Custom"]).unwrap();
    let fcfg = cfg.with_trailer_allowlist(&allow_forb);
    let lcfg = lenient.with_trailer_allowlist(&allow_forb);
    let ocfg = cfg.with_trailer_allowlist(&a16);
    let ncfg = cfg.with_optional_trailer_allowlist(None);
    eq!(
        fcfg.validate_trailers(b"Content-Length: 5\r\n") => Err(E::TrailerFramingHeader);
        fcfg.validate_trailers(b"X_Custom: 1\r\n") => Err(E::TrailerUnderscore);
        lcfg.validate_trailers(b"X_Custom: 1\r\n") => Ok(());
        lcfg.validate_trailers(b"X_Other: 1\r\n") => Err(E::TrailerNotAllowed);
        acfg.validate_trailers(b"X-Unexpected: a\x01b\r\n") => Err(E::TrailerMalformedValue);
        ocfg.validate_trailers(b"ETag: \"v1\"\r\n") => Err(E::TrailerNotAllowed);
        ncfg.validate_trailers(undeclared_trl) => Ok(());
        ncfg.decode_chunked_with(undeclared_wire, |_| {}) => Ok(undeclared_wire.len());
    );
}

mod wave9g_secure_ergonomics {
    use marbhttp_body_secure::multipart::{parse_content_disposition, MultipartError, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
    use marbhttp_body_secure::{framing_from_secure_request_headers, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SliceSink, Step};
    use marbhttp_header_secure::compact_items;

    compact_items! {
        #[test] fn secure_multipart_from_content_type_and_utf8_encoder_roundtrip() {
            let (ct, cfg) = (b"multipart/form-data; boundary=\"sec-wave9g-bnd\"", SecureMultipartConfig::new());
            assert_eq!((SecureMultipartDecoder::from_content_type(b"text/plain; boundary=a", cfg).unwrap_err(), SecureMultipartDecoder::from_content_type(b"multipart/form-data; boundary=a; boundary=b", cfg).unwrap_err()), (MultipartError::InvalidBoundary, MultipartError::InvalidBoundary));
            let (mut enc, mut buf) = (SecureMultipartEncoder::new(b"sec-wave9g-bnd", cfg).unwrap(), [0u8; 1024]); let mut sink = SliceSink::new(&mut buf);
            assert_eq!((enc.start_form_part_utf8(b"file", Some("ok.txt"), None, [(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink), sink.as_slice().len()), (Err(MultipartError::ForbiddenHeader), 0));
            let orig = "secure-café-2026.txt";
            enc.start_form_part_utf8(b"file", Some(orig), Some(b"text/plain"), [(b"X-Safe".as_slice(), b"yes".as_slice())], &mut sink).unwrap();
            enc.write_body(b"payload", &mut sink).unwrap(); enc.finish(&mut sink).unwrap();
            let mut dec = SecureMultipartDecoder::from_content_type(ct, cfg).unwrap(); assert_eq!(dec.boundary(), b"sec-wave9g-bnd");
            let (wire, mut cur, mut cd_val, mut body) = (sink.as_slice(), 0usize, Vec::new(), Vec::new());
            loop { match dec.step(&wire[cur..]).unwrap() { MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => cur += consumed, MultipartStep::Header { name, value, consumed } => { if name.eq_ignore_ascii_case(b"Content-Disposition") { cd_val = value.to_vec(); } cur += consumed; } MultipartStep::Body { data, consumed } => { body.extend_from_slice(data); cur += consumed; } MultipartStep::Done { consumed } => { cur += consumed; break; } MultipartStep::Incomplete { .. } => panic!("unexpected incomplete") } }
            assert_eq!((cur, body.as_slice(), parse_content_disposition(&cd_val).unwrap().resolved_filename(&mut [0u8; 64]).unwrap()), (wire.len(), b"payload".as_slice(), Some(orig)));
        }

        #[test] fn secure_expect_417_and_keep_alive_reset_latching() {
            let cfg = SecureBodyConfig::new();
            let bad = [(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"4".as_slice()), (b"Expect".as_slice(), b"unknown-token".as_slice())];
            assert_eq!((framing_from_secure_request_headers(bad, 1, &cfg), SecureBodyDecoder::from_request_headers(bad, 1, cfg).unwrap_err()), (Err(SecureBodyError::ExpectationFailed), SecureBodyError::ExpectationFailed));
            let mut dec = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"3".as_slice()), (b"Expect".as_slice(), b"100-continue".as_slice())], 1, cfg).unwrap();
            assert!(dec.expects_100_continue() && dec.step(b"abc") == Ok(Step::Data { data: b"abc", consumed: 3 }) && dec.is_done());
            assert_eq!((dec.reset_from_request_headers(bad, 1), dec.is_errored(), dec.step(b"x")), (Err(SecureBodyError::ExpectationFailed), true, Err(SecureBodyError::ExpectationFailed)));
        }
    }

    #[cfg(feature = "std")]
    mod std_secure_io_tests {
        use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyEncoder, SecureBodyReader};
        use marbhttp_header_secure::compact_items;
        use std::io::{Cursor, ErrorKind, Read, Write};

        compact_items! {
            #[test] fn secure_body_writer_and_reader_roundtrip_and_forbidden_trailer_guard() {
                let mut w_bad = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new());
                w_bad.write_all(b"hello").unwrap();
                assert_eq!(w_bad.finish_with_trailers([(b"Host".as_slice(), b"evil.com".as_slice())]).unwrap_err().kind(), ErrorKind::InvalidInput);
                let mut w_ok = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new());
                w_ok.write_all(b"secure ").unwrap(); w_ok.write_all(b"stream").unwrap();
                let wire = w_ok.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256=abc".as_slice())]).unwrap();
                let mut reader = SecureBodyReader::<_, 32>::new(Cursor::new(wire), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
                let mut decoded = Vec::new(); reader.read_to_end(&mut decoded).unwrap();
                assert!(decoded == b"secure stream" && reader.decoder().is_done());
            }
        }
    }
}

mod wave16_secure_guards {
    use super::test_sink::TestSink;
    use marbhttp_body_secure::{
        decode_secure_chunked_with,
        form::{FormError, SecureFormConfig, SecureFormEncoder},
        multipart::{FieldRule, FormPartSpec, MultipartError, MultipartFieldRules, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder},
        sse::{SecureSseConfig, SecureSseDecoder, SecureSseEncoder, SseError, SseStep},
        validate_trailers, DrainStep, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureFraming, SecureTrailerIter,
    };

    #[test]
    fn secure_sse_comment_limit_matches_decoder_and_single_pass_data() {
        let cfg = SecureSseConfig::new().with_max_comment_bytes(5);
        let mut enc = SecureSseEncoder::new(cfg);
        let mut wire = TestSink::default();
        // 4-byte comment -> ": abcd\n" -> decoder strips ":" leaving " abcd" (5 bytes == limit)
        enc.comment(b"abcd", &mut wire).unwrap();
        assert_eq!(wire.0, b": abcd\n");
        let mut dec = SecureSseDecoder::new(cfg);
        assert_eq!(dec.step(&wire.0), Ok(SseStep::Comment { comment: b" abcd", consumed: 7 }));
        // Next 1-byte comment exceeds cumulative limit of 5
        assert_eq!(enc.comment(b"x", &mut wire), Err(SseError::CommentTooLarge));

        // Fresh encoder: 5-byte comment would produce 6 decoder comment bytes -> rejected immediately
        let mut enc2 = SecureSseEncoder::new(cfg);
        let mut w2 = TestSink::default();
        assert_eq!(enc2.comment(b"12345", &mut w2), Err(SseError::CommentTooLarge));
        assert!(w2.0.is_empty());

        // Single-pass data rollback on TooManyFields
        let dcfg = SecureSseConfig::new().with_max_fields_per_event(2);
        let mut denc = SecureSseEncoder::new(dcfg);
        let mut dw = TestSink::default();
        assert_eq!(denc.data(b"a\nb\nc", &mut dw), Err(SseError::TooManyFields));
        assert!(dw.0.is_empty());
        assert_eq!(denc.wire_written(), 0);
        denc.data(b"a\r\nb", &mut dw).unwrap();
        assert_eq!(dw.0, b"data: a\ndata: b\n");
    }

    #[test]
    fn secure_form_encoder_single_pass_precedence_and_utf8() {
        let cfg = SecureFormConfig::new().with_max_total_bytes(8);
        let mut enc = SecureFormEncoder::new(cfg);
        let mut out = TestSink::default();
        // NUL takes precedence over InvalidUtf8 and TotalBytesTooLarge
        assert_eq!(enc.field(b"a\xff\0", b"1234567890", &mut out), Err(FormError::NullByte));
        assert_eq!(enc.field(b"a\xff", b"1234567890", &mut out), Err(FormError::InvalidUtf8));
        assert_eq!(enc.field(b"abcd", b"12345", &mut out), Err(FormError::TotalBytesTooLarge));
        assert!(out.0.is_empty());
        enc.field(b"ok", b"12345", &mut out).unwrap();
        assert_eq!(out.0, b"ok=12345");
    }

    #[test]
    fn secure_truncated_malformed_trailers_and_htab_simd() {
        let cfg = SecureBodyConfig::new();
        for bad in [&b"0\r\nfoo\r"[..], b"0\r\n:bar\r"] {
            assert_eq!(decode_secure_chunked_with(bad, &cfg, |_| {}), Err(SecureBodyError::MalformedTrailer));
            let mut d = SecureChunkedDecoder::new(cfg);
            assert_eq!(d.step(bad), Err(SecureBodyError::MalformedTrailer));
        }

        // Long HTAB-containing trailer value accepted via SIMD, forbidden CTL after HTAB rejected
        let good = format!("X-Good: a\t{}\tb\r\n", "v".repeat(128));
        assert_eq!(validate_trailers(good.as_bytes(), &cfg), Ok(()));
        let collected: Vec<_> = SecureTrailerIter::new(good.as_bytes(), cfg).map(|r| r.unwrap()).collect();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].name, b"X-Good");

        let bad_ctl = format!("X-Bad: a\t{}\x07b\r\n", "v".repeat(64));
        assert_eq!(validate_trailers(bad_ctl.as_bytes(), &cfg), Err(SecureBodyError::TrailerMalformedValue));
    }

    #[test]
    fn secure_multipart_rules_and_encoder_ergonomics() {
        let bnd = b"sec-bnd-1";
        let mut enc = SecureMultipartEncoder::new(bnd, SecureMultipartConfig::new()).unwrap();
        let mut ct = TestSink::default();
        assert_eq!(enc.write_content_type(&mut ct).unwrap(), enc.content_type_len());
        assert_eq!(ct.0, b"multipart/form-data; boundary=sec-bnd-1");

        let specs = [FormPartSpec::new(b"doc", 4).with_filename(b"a\"b.txt")];
        let wire_len = SecureMultipartEncoder::form_data_wire_len(bnd, &specs).unwrap();
        let mut wire = TestSink::default();
        enc.start_form_part_escaped(b"doc", Some(b"a\"b.txt"), None, [], &mut wire).unwrap();
        enc.write_body(b"data", &mut wire).unwrap();
        enc.finish(&mut wire).unwrap();
        let wire = wire.0;
        assert_eq!(wire.len() as u64, wire_len);

        let rules = [FieldRule::new(b"doc").with_max_body(3)];
        let fr = MultipartFieldRules::allowlist(&rules);
        let mut dec = SecureMultipartDecoder::new(bnd, SecureMultipartConfig::new()).unwrap();
        let mut cur = 0usize;
        let err = loop {
            match dec.step_with_rules(&wire[cur..], &fr) {
                Ok(MultipartStep::Done { .. }) => panic!("expected PartBodyTooLarge"),
                Ok(
                    MultipartStep::PartStart { consumed }
                    | MultipartStep::Header { consumed, .. }
                    | MultipartStep::HeadersEnd { consumed }
                    | MultipartStep::Body { consumed, .. }
                    | MultipartStep::PartEnd { consumed }
                    | MultipartStep::Incomplete { consumed },
                ) => cur += consumed,
                Err(e) => break e,
            }
        };
        assert_eq!(err, MultipartError::PartBodyTooLarge);
    }

    #[test]
    fn secure_body_decoder_cl_drain_and_collect_bounded() {
        let cfg = SecureBodyConfig::new().with_max_body(32);
        let mut d = SecureBodyDecoder::new(SecureFraming::ContentLength(6), cfg).unwrap();
        assert_eq!(d.drain(b"abcdef", 4), Ok(DrainStep::LimitExceeded { consumed: 4 }));
        assert_eq!(d.drain(b"ef", 4), Ok(DrainStep::Done { consumed: 2 }));
        assert!(d.is_done());

        #[cfg(feature = "alloc")]
        {
            use marbhttp_body_secure::collect_secure_body_bounded;
            let (col, n) = collect_secure_body_bounded(SecureFraming::Chunked, b"3\r\nabc\r\n0\r\nX-Check: 1\r\n\r\n", cfg).unwrap();
            assert_eq!((col.body.as_slice(), n, col.trailers.len()), (b"abc".as_slice(), 25, 1));
            // Forbidden trailer rejected by collect_secure_body_bounded
            assert_eq!(collect_secure_body_bounded(SecureFraming::Chunked, b"0\r\nHost: evil\r\n\r\n", cfg), Err(SecureBodyError::TrailerFramingHeader));
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn secure_body_reader_bufread_and_into_parts() {
        use marbhttp_body_secure::SecureBodyReader;
        use std::io::{BufRead, Cursor};
        let wire = b"4\r\nfoo\n\r\n0\r\n\r\nNEXT";
        let mut r = SecureBodyReader::<_, 4096>::new(Cursor::new(&wire[..]), SecureBodyDecoder::new(SecureFraming::Chunked, SecureBodyConfig::new()).unwrap());
        let mut line = String::new();
        assert_eq!(r.read_line(&mut line).unwrap(), 4);
        assert_eq!(line, "foo\n");
        assert_eq!(r.read_line(&mut line).unwrap(), 0);
        assert_eq!(r.remaining_wire(), b"NEXT");
        let (_, dec, rem, trls) = r.into_parts();
        assert!(dec.is_done());
        assert_eq!(rem, b"NEXT");
        assert!(trls.is_empty());
    }

    #[test]
    fn wave24b_struct_packing_tight_form_budget_and_slow_trailer_precedence() {
        use core::mem::size_of;
        use marbhttp_body_secure::{form::SecureFormDecoder, SliceSink};

        // Struct packing: SecureFormDecoder (-40B), SecureSseDecoder (-40B), SecureMultipartDecoder (-88B)
        assert_eq!(size_of::<SecureFormDecoder>(), size_of::<marbhttp_body::form::FormDecoder>());
        assert_eq!(size_of::<SecureSseDecoder>(), size_of::<marbhttp_body::sse::SseDecoder>());
        assert!(size_of::<SecureMultipartDecoder>() <= size_of::<marbhttp_body::multipart::MultipartDecoder>() + 16);

        const FORM_CFG: SecureFormConfig = SecureFormConfig::new().with_max_fields(12);
        const FORM_DEC: SecureFormDecoder = SecureFormDecoder::new(FORM_CFG);
        assert_eq!(FORM_DEC.secure_config(), FORM_CFG);
        assert_eq!(FORM_DEC.config(), FORM_CFG.inner);

        const SSE_CFG: SecureSseConfig = SecureSseConfig::new().with_max_line_bytes(1024);
        const SSE_DEC: SecureSseDecoder = SecureSseDecoder::new(SSE_CFG);
        assert_eq!(SSE_DEC.secure_config(), SSE_CFG);
        assert_eq!(SSE_DEC.config(), SSE_CFG.inner);

        let mp_cfg = SecureMultipartConfig::new().with_max_header_name(64).with_strict_no_underscores(false);
        let mp_dec = SecureMultipartDecoder::new(b"b", mp_cfg).unwrap();
        assert_eq!(mp_dec.secure_config(), mp_cfg);
        assert_eq!(mp_dec.config(), mp_cfg.inner);

        // Tight-budget FormEncoder valid write and small-sink precedence
        let fcfg = SecureFormConfig::new().with_max_total_bytes(10);
        let mut fenc = SecureFormEncoder::new(fcfg);
        let mut tiny = [0u8; 4];
        assert_eq!(fenc.field(b"a\xff\0", b"1234567890", &mut SliceSink::new(&mut tiny)), Err(FormError::NullByte));
        assert_eq!(fenc.field(b"a\xff", b"1234567890", &mut SliceSink::new(&mut tiny)), Err(FormError::InvalidUtf8));
        assert_eq!(fenc.field(b"a b", b"12345678", &mut SliceSink::new(&mut tiny)), Err(FormError::TotalBytesTooLarge));
        assert_eq!(fenc.field(b"a b", b"12", &mut SliceSink::new(&mut tiny)), Err(FormError::SinkOverflow));
        let mut out = TestSink::default();
        assert_eq!(fenc.field(b"a b", b"123456", &mut out), Ok(10));
        assert_eq!(out.0, b"a+b=123456");

        // Slow trailer validation error precedence with CTL bytes
        let tcfg = SecureBodyConfig::new().with_max_trailer_line(32);
        assert_eq!(validate_trailers(b"Host: a\x01\r\n", &tcfg), Err(SecureBodyError::TrailerFramingHeader));
        assert_eq!(validate_trailers(b"X_Bad: a\x01\r\n", &tcfg), Err(SecureBodyError::TrailerUnderscore));
        assert_eq!(validate_trailers(b"X Bad: a\x01\r\n", &tcfg), Err(SecureBodyError::TrailerMalformedName));
        assert_eq!(validate_trailers(b"X-Ok: a\x01\r\n", &tcfg), Err(SecureBodyError::TrailerMalformedValue));
        assert_eq!(decode_secure_chunked_with(b"0\r\nX-Ok: a\x01", &tcfg, |_| {}), Err(SecureBodyError::Incomplete));
        assert_eq!(decode_secure_chunked_with(b"0\r\nX-Ok: a\x01\r", &tcfg, |_| {}), Err(SecureBodyError::Incomplete));
        assert_eq!(decode_secure_chunked_with(b"0\r\nX-Ok: a\x01\rx", &tcfg, |_| {}), Err(SecureBodyError::MalformedTrailer));
    }
}

mod wave25b_secure_guards {
    use marbhttp_body::multipart::{MultipartError, MultipartStep};
    use marbhttp_body::sse::{SseError, SseStep};
    use marbhttp_body_secure::multipart::{SecureMultipartConfig, SecureMultipartDecoder, SecureMultipartEncoder};
    use marbhttp_body_secure::sse::{SecureSseConfig, SecureSseDecoder};
    use marbhttp_body_secure::{validate_trailers, Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureTrailerIter, SliceSink, Step};
    use marbhttp_header_secure::compact_items;

    compact_items! {
        #[test] fn secure_chunked_long_hex_varied_and_overhead_limits() {
            let big = vec![b'z'; 0x10003];
            let mut wire = Vec::new();
            wire.extend_from_slice(b"10003;e=1\r\n");
            wire.extend_from_slice(&big);
            wire.extend_from_slice(b"\r\n0000000000000004\r\ntest\r\n0\r\n\r\n");
            let cfg = SecureBodyConfig::new().with_max_body(1 << 20);
            let mut eager = Vec::new();
            let consumed = cfg.with_optional_trailer_allowlist(None).decode_chunked_with(&wire, |d| eager.extend_from_slice(d)).unwrap();
            assert_eq!((consumed, eager.len()), (wire.len(), big.len() + 4));

            for step_sz in [7, 1024, wire.len()] {
                let (mut dec, mut bdec, mut pos, mut end, mut out) = (
                    SecureChunkedDecoder::new(cfg),
                    SecureBodyDecoder::new(Framing::Chunked, cfg).unwrap(),
                    0usize,
                    step_sz.min(wire.len()),
                    Vec::new(),
                );
                while !dec.is_done() {
                    match dec.step(&wire[pos..end]).unwrap() {
                        Step::Data { data, consumed } => { out.extend_from_slice(data); pos += consumed; }
                        Step::End { consumed, .. } => { assert_eq!(dec.wire_read(), (pos + consumed) as u64); break; }
                        Step::Incomplete { consumed } => { pos += consumed; end = (end + step_sz).min(wire.len()); }
                    }
                    assert_eq!(dec.wire_read(), pos as u64);
                    if pos == end { end = (end + step_sz).min(wire.len()); }
                }
                assert!(dec.is_done() && out == eager);

                let (mut bpos, mut bend, mut bout) = (0usize, step_sz.min(wire.len()), Vec::new());
                while !bdec.is_done() {
                    match bdec.step(&wire[bpos..bend]).unwrap() {
                        Step::Data { data, consumed } => { bout.extend_from_slice(data); bpos += consumed; }
                        Step::End { consumed, .. } => { assert_eq!(bdec.wire_read(), (bpos + consumed) as u64); break; }
                        Step::Incomplete { consumed } => { bpos += consumed; bend = (bend + step_sz).min(wire.len()); }
                    }
                    assert_eq!(bdec.wire_read(), bpos as u64);
                    if bpos == bend { bend = (bend + step_sz).min(wire.len()); }
                }
                assert!(bdec.is_done() && bout == eager);
            }

            let ovh_cfg = SecureBodyConfig::new().with_max_extension(2048).with_max_total_ext_bytes(200_000).with_max_body(1 << 20);
            let ext = format!("1;a={}\r\nx\r\n", "b".repeat(1000));
            let mut ovh_wire = Vec::new();
            for _ in 0..120 { ovh_wire.extend_from_slice(ext.as_bytes()); }
            ovh_wire.extend_from_slice(b"0\r\n\r\n");
            let mut dec = SecureChunkedDecoder::new(ovh_cfg);
            let mut pos = 0;
            let mut err = None;
            while pos < ovh_wire.len() {
                match dec.step(&ovh_wire[pos..]) {
                    Ok(Step::Data { consumed, .. }) => pos += consumed,
                    Ok(Step::End { .. } | Step::Incomplete { .. }) => break,
                    Err(e) => { err = Some(e); break; }
                }
            }
            assert_eq!(err, Some(SecureBodyError::OverheadTooLarge));
        }

        #[test] fn secure_sse_limits_on_split_and_buffered_paths() {
            let mut dec = SecureSseDecoder::new(SecureSseConfig::new().with_max_line_bytes(16));
            assert_eq!(dec.step(&[b'a'; 10]), Ok(SseStep::Incomplete { consumed: 0 }));
            assert_eq!(dec.step(&[b'a'; 17]), Err(SseError::LineTooLong));

            let mut dec2 = SecureSseDecoder::new(SecureSseConfig::new().with_max_stream_bytes(20));
            assert_eq!(dec2.step(b"data: 123456\n"), Ok(SseStep::Data { data: b"123456", consumed: 13 }));
            assert_eq!(dec2.step(b"data: 789012"), Err(SseError::StreamTooLarge));

            let mut dec3 = SecureSseDecoder::new(SecureSseConfig::new().with_max_comment_bytes(8));
            assert_eq!(dec3.step(b":123456789"), Err(SseError::CommentTooLarge));

            let mut dec4 = SecureSseDecoder::new(SecureSseConfig::new().with_max_event_bytes(20));
            assert_eq!(dec4.step(b"data: 12345678\n"), Ok(SseStep::Data { data: b"12345678", consumed: 15 }));
            assert_eq!(dec4.step(b"data: 90123"), Err(SseError::EventTooLarge));
        }

        #[test] fn secure_short_trailers_and_multipart_controls() {
            let cfg = SecureBodyConfig::new();
            let short_trls = b"a: 1\r\nx-b: 2\r\nx-16-byte-hdr: val\r\n";
            assert_eq!(validate_trailers(short_trls, &cfg), Ok(()));
            let count = SecureTrailerIter::new(short_trls, cfg).collect::<Result<Vec<_>, _>>().unwrap().len();
            assert_eq!(count, 3);
            assert_eq!(validate_trailers(b"a: 1\x7f\r\n", &cfg), Err(SecureBodyError::TrailerMalformedValue));

            let bnd = b"----SecBoundary12345";
            let body = b"{\"k\":\"v\"}\r\n".repeat(4000);
            let wire = [b"--".as_slice(), bnd, b"\r\nContent-Disposition: form-data; name=\"d\"\r\n\r\n", &body, b"\r\n--", bnd, b"--\r\n"].concat();
            let mut mdec = SecureMultipartDecoder::new(bnd, SecureMultipartConfig::new()).unwrap();
            let (mut pos, mut got) = (0usize, Vec::new());
            while pos < wire.len() {
                match mdec.step(&wire[pos..]).unwrap() {
                    MultipartStep::Body { data, consumed } => { got.extend_from_slice(data); pos += consumed; }
                    MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } | MultipartStep::Done { consumed } | MultipartStep::Incomplete { consumed } => pos += consumed,
                }
                if mdec.is_done() { break; }
            }
            assert!(mdec.is_done() && got == body);

            for bad in ["a\0b.txt", "a\tb.txt", "a\rb.txt", "a\nb.txt", "a\x7fb.txt"] {
                let mut enc = SecureMultipartEncoder::new(b"bnd", SecureMultipartConfig::new()).unwrap();
                let mut buf = [0u8; 256];
                let mut sink = SliceSink::new(&mut buf);
                assert_eq!(enc.start_form_part_utf8(b"f", Some(bad), None, [], &mut sink), Err(MultipartError::InvalidField));
            }
        }
    }
}

#[path = "../../marbhttp-body/tests/common/hash.rs"]
mod hash_util;

mod secure_chunked_trailer_and_hash_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body_secure::{
        decode_secure_chunked_in_place, decode_secure_chunked_with_trailers, validate_trailers, SecureAllowlistConfig, SecureBodyConfig, SecureBodyError, SecureChunkedDecoder, SecureEncodePolicy, SecureTrailerIter,
        TrailerAllowlist,
    };

    #[test]
    fn secure_avx2_trailer_straddle_boundaries_16_to_68_bytes() {
        let cfg = SecureBodyConfig::new();
        for val_len in 8..=68 {
            let val = vec![b'a'; val_len];
            let trl_block = [b"X-Hdr: ".as_slice(), &val, b"\r\n"].concat();
            let wire = [b"0\r\n".as_slice(), &trl_block, b"\r\n"].concat();
            assert_eq!(validate_trailers(&trl_block, &cfg), Ok(()));
            let dec = decode_secure_chunked_with_trailers(&wire, &cfg, |_| {}).unwrap();
            let trls: Vec<_> = SecureTrailerIter::new(dec.trailers, cfg).map(|r| r.unwrap()).collect();
            assert_eq!(trls.len(), 1);
            assert_eq!(trls[0].value, val.as_slice());

            let mut ip_buf = wire.clone();
            let ip = decode_secure_chunked_in_place(&mut ip_buf, &cfg).unwrap();
            assert_eq!(ip.trailers(&ip_buf), trl_block.as_slice());

            for ctl in [0x00u8, 0x01, 0x07, 0x1F, 0x7F] {
                for ctl_pos in [0, 15, 16, 31, 32, 33, 47, 48, 63, 64] {
                    if ctl_pos < val_len {
                        let mut bv = vec![b'v'; val_len];
                        bv[ctl_pos] = ctl;
                        let bad_block = [b"X-Ctl: ".as_slice(), &bv, b"\r\n"].concat();
                        let bwire = [b"0\r\n".as_slice(), &bad_block, b"\r\n"].concat();
                        assert_eq!(validate_trailers(&bad_block, &cfg), Err(SecureBodyError::TrailerMalformedValue), "val_len={val_len} ctl={ctl:#x} ctl_pos={ctl_pos}");
                        assert_eq!(decode_secure_chunked_with_trailers(&bwire, &cfg, |_| {}), Err(SecureBodyError::TrailerMalformedValue));
                        let mut ip_bad = bwire.clone();
                        assert_eq!(decode_secure_chunked_in_place(&mut ip_bad, &cfg), Err(SecureBodyError::TrailerMalformedValue));
                        let mut pull = SecureChunkedDecoder::new(cfg);
                        assert_eq!(pull.step(&bwire), Err(SecureBodyError::TrailerMalformedValue));
                    }
                }
            }
        }

        // Multi-line 16-to-64-byte AVX2 straddles: second trailer's name, forbidden-header check,
        // control-byte validation, and CRLF straddle 16/32/48/64-byte SIMD boundaries.
        for first_val_len in 8..=56 {
            let v1 = vec![b's'; first_val_len];
            let ok_block = [b"X-First: ".as_slice(), &v1, b"\r\nX-Second: ok-value-123456\r\n"].concat();
            let ok_wire = [b"0\r\n".as_slice(), &ok_block, b"\r\n"].concat();
            assert_eq!(validate_trailers(&ok_block, &cfg), Ok(()));
            let dec = decode_secure_chunked_with_trailers(&ok_wire, &cfg, |_| {}).unwrap();
            assert_eq!(SecureTrailerIter::new(dec.trailers, cfg).collect::<Result<Vec<_>, _>>().unwrap().len(), 2);

            let forbidden_wire = [b"0\r\nX-First: ".as_slice(), &v1, b"\r\nContent-Length: 10\r\n\r\n"].concat();
            assert_eq!(decode_secure_chunked_with_trailers(&forbidden_wire, &cfg, |_| {}), Err(SecureBodyError::TrailerFramingHeader));
            assert_eq!(decode_secure_chunked_in_place(&mut forbidden_wire.clone(), &cfg), Err(SecureBodyError::TrailerFramingHeader));
            assert_eq!(SecureChunkedDecoder::new(cfg).step(&forbidden_wire), Err(SecureBodyError::TrailerFramingHeader));

            let ctl_wire = [b"0\r\nX-First: ".as_slice(), &v1, b"\r\nX-Second: bad\x7fval\r\n\r\n"].concat();
            assert_eq!(decode_secure_chunked_with_trailers(&ctl_wire, &cfg, |_| {}), Err(SecureBodyError::TrailerMalformedValue));
            assert_eq!(SecureChunkedDecoder::new(cfg).step(&ctl_wire), Err(SecureBodyError::TrailerMalformedValue));
        }
    }

    #[test]
    fn secure_body_types_implement_hash_eq_clone_debug() {
        assert_hash_eq(SecureBodyError::TrailerFramingHeader);
        assert_hash_eq(SecureBodyConfig::new());
        let allow = TrailerAllowlist::from_slice(&[b"x-digest"]);
        assert_hash_eq(allow);
        assert_hash_eq(SecureAllowlistConfig { config: SecureBodyConfig::new(), allowlist: Some(&allow) });
        assert_hash_eq(SecureEncodePolicy::new(SecureBodyConfig::new()));
    }

    #[test]
    fn secure_header_cap_uses_max_trailer_line_and_slow_trailer_single_pass() {
        use marbhttp_body_secure::{framing_from_secure_request_headers, Framing};

        // Custom smaller cap rejects value > max_trailer_line
        let small_cfg = SecureBodyConfig::new().with_max_trailer_line(32);
        let v33 = vec![b'a'; 33];
        assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Val".as_slice(), v33.as_slice())], 1, &small_cfg), Err(SecureBodyError::FramingConflict));
        assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Val".as_slice(), &v33[..32])], 1, &small_cfg), Ok(Framing::NoBody));

        // Custom larger cap (> 8192) allows value up to max_trailer_line
        let big_cfg = SecureBodyConfig::new().with_max_trailer_line(10_000);
        let v9000 = vec![b'b'; 9000];
        assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Big".as_slice(), v9000.as_slice())], 1, &big_cfg), Ok(Framing::NoBody));

        // Single-pass slow trailer fallback: underscore-allowed line followed by valid and invalid lines
        let us_cfg = SecureBodyConfig::new().with_strict_no_underscores(false);
        assert_eq!(validate_trailers(b"X_First: ok\r\nX-Second: ok2\r\n", &us_cfg), Ok(()));
        assert_eq!(validate_trailers(b"X_First: ok\r\nContent-Length: 5\r\n", &us_cfg), Err(SecureBodyError::TrailerFramingHeader));
        assert_eq!(validate_trailers(b"X_First: bad\x01\r\nX-Second: ok\r\n", &us_cfg), Err(SecureBodyError::TrailerMalformedValue));
    }

    #[test]
    fn compact_outbound_trailer_policies_size_and_enforcement() {
        use marbhttp_body_secure::{EncodeError, Framing, ResumableTrailerEncoder, SecureAllowlistEncodePolicy, SliceSink};

        assert!(core::mem::size_of::<SecureBodyConfig>() < 112);
        assert!(core::mem::size_of::<SecureAllowlistEncodePolicy<'_>>() < 112);

        let cfg = SecureBodyConfig::new().with_max_trailers(2).with_max_trailer_name(16);
        let mut buf = [0u8; 128];

        // SecureBodyConfig directly as EncodePolicy on marbhttp_body::ChunkedEncoder & BodyEncoder
        let mut ce = marbhttp_body::ChunkedEncoder::with_policy(cfg);
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(ce.finish_with_trailers([(b"Content-Length".as_slice(), b"5".as_slice())], &mut sink), Err(EncodeError::ForbiddenTrailer));
        assert_eq!(ce.finish_with_trailers([(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink), Err(EncodeError::ForbiddenTrailer));
        assert_eq!(ce.finish_with_trailers([(b"X-Too-Long-Trailer-Name".as_slice(), b"1".as_slice())], &mut sink), Err(EncodeError::InvalidTrailerName));
        assert_eq!(ce.finish_with_trailers([(b"X-Ok".as_slice(), b"1".as_slice())], &mut sink), Ok(14));
        assert_eq!(sink.as_slice(), b"0\r\nX-Ok: 1\r\n\r\n");

        let mut be = marbhttp_body::BodyEncoder::with_policy(Framing::Chunked, cfg);
        let mut sink2 = SliceSink::new(&mut buf);
        be.write(b"hi", &mut sink2).unwrap();
        assert_eq!(be.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice()), (b"X-B".as_slice(), b"2".as_slice()), (b"X-C".as_slice(), b"3".as_slice())], &mut sink2), Err(EncodeError::ForbiddenTrailer));
        assert_eq!(be.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut sink2), Ok(13));

        // SecureAllowlistEncodePolicy<'a> with borrowed TrailerAllowlist
        let allow = TrailerAllowlist::from_slice(&[b"X-Digest"]);
        let pol = cfg.with_encode_allowlist(&allow);
        assert_hash_eq(pol);
        assert_eq!(SecureAllowlistEncodePolicy::default().allowlist, None);
        assert_eq!(pol, SecureAllowlistEncodePolicy::with_allowlist(cfg, &allow));

        let mut ce2 = pol.chunked_encoder();
        let mut sink3 = SliceSink::new(&mut buf);
        assert_eq!(ce2.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut sink3), Err(EncodeError::ForbiddenTrailer));
        assert_eq!(ce2.finish_with_trailers([(b"x-digest".as_slice(), b"sha256".as_slice())], &mut sink3), Ok(23));
        assert_eq!(sink3.as_slice(), b"0\r\nx-digest: sha256\r\n\r\n");

        let mut be2 = pol.body_encoder(Framing::Chunked);
        let mut sink4 = SliceSink::new(&mut buf);
        assert_eq!(be2.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut sink4), Err(EncodeError::ForbiddenTrailer));
        assert_eq!(be2.finish_with_trailers([(b"X-Digest".as_slice(), b"ok".as_slice())], &mut sink4), Ok(19));

        let mut rte: ResumableTrailerEncoder<'_, SecureAllowlistEncodePolicy<'_>> = pol.resumable_trailers(&[(b"X-Other", b"1")]);
        assert_eq!(rte.write_to(&mut buf), Err(EncodeError::ForbiddenTrailer));
        let mut rte_ok = pol.resumable_trailers(&[(b"X-Digest", b"ok")]);
        let n = rte_ok.write_to(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"0\r\nX-Digest: ok\r\n\r\n");
    }
}
