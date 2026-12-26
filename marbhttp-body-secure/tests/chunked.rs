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
    eq!(dec.consumed => simd_wire.len(); dec.trailers => simd_trl.as_slice(); drive_ch(simd_wire, c, usize::MAX).unwrap().2.as_slice() => simd_trl.as_slice(); ipr.body(&ip) => b"hello".as_slice(); ipr.trailers(&ip) => simd_trl.as_slice(); validate_trailers(simd_trl, &c) => Ok(()); drive_ch(&ext_w, c8k, 1).unwrap().0 => b"hello".to_vec(); drive_ip(&ext_w, c8k, 1).unwrap().0 => b"hello".to_vec(); drive_ch(&trl_w, c8k, 1).unwrap().2 => trl_l.clone(); drive_ip(&trl_w, c8k, 1).unwrap().2 => trl_l; validate_trailers(b"X_Bad;1: v\r\n", &c) => Err(E::TrailerUnderscore); validate_trailers(b"X_Bad;1: v\r\n", &len) => Err(E::TrailerMalformedName); drive_ch(lf, ns, 1).unwrap() => (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()); decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &len, |_| {}) => Ok(18); decode_secure_chunked_with(b"0\r\nX-V: ok\t\x80\xff\r\n\r\n", &c, |_| {}) => Ok(17));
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
        eq!(validate_trailers(&raw, &strict) => Err(E::TrailerFramingHeader); SecureTrailerIter::new(&raw, strict).next().unwrap() => Err(E::TrailerFramingHeader); validate_trailers(&[lower.as_slice(), b": v\r\n"].concat(), &strict) => Err(E::TrailerFramingHeader); encode_chunk_end_with_trailers([(hdr, b"val".as_slice())], &mut sink) => Err(EE::ForbiddenTrailer); sink.len() => 0; encode_chunk_end_with_trailers_config([(obf.as_slice(), b"val".as_slice())], &lenient, Some(&[obf.as_slice()]), &mut sink) => Err(EE::ForbiddenTrailer); sink.len() => 0);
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
    eq!(be.write(b"ok", &mut sink) => Ok(7); be.finish_with_trailers([(b"X-Digest".as_slice(), b"a".as_slice()), (b"Server-Timing".as_slice(), b"b".as_slice())], &mut sink) => Err(EE::ForbiddenTrailer); be.finish_with_allowed_trailers([(b"X-Dyn".as_slice(), b"1".as_slice())], &[b"X-Dyn"], &mut sink) => Err(EE::ForbiddenTrailer); be.finish_with_allowed_trailers([(b"X-Digest".as_slice(), b"1".as_slice())], &[b"X-Digest"], &mut sink) => Ok(18); be.is_finished() => true; drive_ch(sink.as_slice(), strict, 5).unwrap().0 => b"ok".to_vec(); svf.slices() => [b"2\r\n".as_slice(), b"hi", b"\r\n0\r\n\r\n"]; svf.is_final() => true; senc.is_finished() => true; sbe.framing() => F::Chunked; sbe.frame_chunk(b"a").unwrap().slices() => [b"1\r\n".as_slice(), b"a", b"\r\n"]; sbe.frame_final_chunk(b"b").unwrap().slices() => [b"1\r\n".as_slice(), b"b", b"\r\n0\r\n\r\n"]; sbe.is_finished() => true; BodyEncoder::for_response(0, 200, M::Other, None).unwrap().framing() => F::CloseDelimited; BodyEncoder::for_request(0, None, true).map(|e| e.framing()) => Err(EE::InvalidFraming); BodyEncoder::for_request_with_config(1, Some(3), false, strict).unwrap().framing() => F::ContentLength(3));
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
    eq!(decode_secure_chunked_with(&abusive_150, &c, |_| {}) => Err(E::MalformedChunkExtension); decode_secure_chunked_with(&abusive_150, &c.with_max_total_ext_bytes(usize::MAX).with_max_total_trailer_bytes(usize::MAX), |_| {}) => Err(E::OverheadTooLarge); framing_from_secure_headers(cl33, 1, F::NoBody, &rc) => Err(E::BodyTooLarge); framing_from_secure_request_headers(cl33, 1, &rc) => Err(E::BodyTooLarge); framing_from_secure_response_headers(cl33, 1, 200, M::Other, &rc) => Err(E::BodyTooLarge); framing_from_secure_response_headers(cl33, 1, 200, M::Head, &rc) => Ok(F::NoBody); framing_from_secure_response_headers(cl33, 1, 304, M::Other, &rc) => Ok(F::NoBody));
    for_cases!(
        |code, cl, ch, m, expected| { eq!(framing_from_secure_response(cl, ch, code, m) => expected; framing_from_secure_response_outcome(&mk_resp(code, cl, ch), m) => expected; SecureBodyDecoder::from_secure_response_outcome(&mk_resp(code, cl, ch), m, rc).map(|d| d.framing()) => expected); };
        100, None, false, M::Other, Ok(F::NoBody); 100, Some(5), false, M::Other, Err(E::FramingConflict); 100, None, true, M::Other, Err(E::FramingConflict); 100, Some(5), true, M::Other, Err(E::FramingConflict);
        204, None, false, M::Other, Ok(F::NoBody); 204, Some(5), false, M::Other, Err(E::FramingConflict); 204, None, true, M::Other, Err(E::FramingConflict); 204, Some(5), true, M::Other, Err(E::FramingConflict);
        304, Some(5), false, M::Other, Ok(F::NoBody); 304, None, true, M::Other, Err(E::FramingConflict); 304, Some(5), true, M::Other, Err(E::FramingConflict); 200, Some(9), false, M::Head, Ok(F::NoBody);
        200, Some(9), true, M::Head, Err(E::FramingConflict); 200, Some(9), false, M::Connect, Err(E::FramingConflict); 200, None, false, M::Connect, Ok(F::NoBody); 200, Some(9), true, M::Connect, Err(E::FramingConflict);
        407, Some(15), false, M::Connect, Ok(F::ContentLength(15)); 200, None, true, M::Other, Ok(F::Chunked); 200, None, false, M::Other, Ok(F::CloseDelimited); 200, Some(5), true, M::Other, Err(E::FramingConflict);
    );
    let check5 = |hdrs: &[(&[u8], &[u8])], ver: u8, code: u16, method: M, cfg: C| {
        eq!(framing_from_secure_headers(hdrs.iter().copied(), ver, F::NoBody, &cfg).unwrap_err() => E::FramingConflict; framing_from_secure_request_headers(hdrs.iter().copied(), ver, &cfg).unwrap_err() => E::FramingConflict; framing_from_secure_response_headers(hdrs.iter().copied(), ver, code, method, &cfg).unwrap_err() => E::FramingConflict; SecureBodyDecoder::from_request_headers(hdrs.iter().copied(), ver, cfg).unwrap_err() => E::FramingConflict; SecureBodyDecoder::from_response_headers(hdrs.iter().copied(), ver, code, method, cfg).unwrap_err() => E::FramingConflict);
    };
    "Content_Length Transfer_Encoding H_o_s_t C_o_n_n_e_c_t_i_o_n U_p_g_r_a_d_e Http2_Settings C_o_n_t_e_n_t_-_L_e_n_g_t_h"
        .split_whitespace()
        .map(str::as_bytes)
        .for_each(|obf| [(200, M::Other, strict), (204, M::Other, lenient), (200, M::Head, lenient)].into_iter().for_each(|(code, m, cfg)| check5(&[(obf, b"5")], 1, code, m, cfg)));
    for_cases!(
        |k: &[u8], v: &[u8]| { check5(&[(k, v)], 1, 200, M::Other, strict); };
        b"X_Custom", b"1"; b"", b"1"; b"Bad Name", b"1"; b"X-Val", b"abc\x00def"; b"X-Val", b"abc\r\nInject: 1";
        b"Connection", b"keep-alive, content-length"; b"Connection", b"transfer-encoding"; b"Connection", b"host";
    );
    let (req, resp) = (
        |h: &[(&[u8], &[u8])], v, cfg: &C| framing_from_secure_request_headers(h.iter().copied(), v, cfg),
        |h: &[(&[u8], &[u8])], code, m, cfg: &C| framing_from_secure_response_headers(h.iter().copied(), 1, code, m, cfg),
    );
    eq!(req(&[(b"Host", b"a.com"), (b"Host", b"b.com")], 1, &strict) => Err(E::FramingConflict); req(&[(b"Host", b"a.com"), (b"X_Custom", b"1")], 1, &lenient) => Ok(F::NoBody); req(&[(b"Host", b"a.com"), (b"X-Very-Long-Header_Name", b"1")], 1, &strict) => Err(E::FramingConflict); req(&[(b"Host", b"a.com"), (b"X-Very-Long-Header_Name", b"1")], 1, &lenient) => Ok(F::NoBody); req(&[(b"X-No-Host", b"1")], 1, &strict) => Err(E::FramingConflict); req(&[(b"X-No-Host", b"1")], 0, &strict) => Ok(F::NoBody); req(&[(b"Host", b"bad host")], 1, &strict) => Err(E::FramingConflict); req(&[(b"Connection", b"keep-alive\x00")], 1, &strict) => Err(E::FramingConflict); resp(&[(b"Host", b"a.com"), (b"Host", b"b.com")], 200, M::Other, &strict) => Ok(F::CloseDelimited); resp(&[(b"Host", b"bad\x00val")], 200, M::Other, &strict) => Err(E::FramingConflict); req(&[(&[b'a'; 257], b"1")], 1, &strict) => Err(E::FramingConflict); req(&[(b"X-Big", &vec![b'v'; 65_537])], 1, &strict) => Err(E::FramingConflict); req(&[(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"abc")], 1, &strict) => Err(E::MalformedContentLength); req(&[(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"33")], 1, &rc) => Err(E::BodyTooLarge));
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
    eq!(framing_from_secure_outcome(&mk_req(Some(7), true)) => Err(E::FramingConflict); d.step(b"0\r\nX_Bad: 1\r\n\r\n") => Err(E::TrailerUnderscore); d.is_errored() => true; d.can_keep_alive() => false; d.reset(F::Chunked) => Ok(()); d.is_errored() => false; d.drain(b"2\r\nhi\r\n0\r\nX-Ok: 1\r\n\r\nNEXT", 32) => Ok(DrainStep::Done { consumed: 21 }); d.can_keep_alive() => true; d.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); d.framing() => F::ContentLength(0); d.is_done() => false; d.is_errored() => true; d.can_keep_alive() => false; decode_secure_chunked_with_trailer_cb(sw, &c, |s| body.extend_from_slice(s), |t| trls.push(t)) => Ok(sw.len()); body.as_slice() => b"test".as_slice(); trls => vec![Trailer { name: b"!#$%&'*+-.^`|~", value: b"ok\x80\xff" }, Trailer { name: b"X-2", value: b"v" }]; decode_secure_cl(b"hello!", 5, &rc) => Ok(b"hello".as_slice()); cl.step(b"ab") => Ok(Step::Data { data: b"ab", consumed: 2 }); cd.step(b"xyz") => Ok(Step::Data { data: b"xyz", consumed: 3 }); cl.wire_read() => 2; cd.wire_read() => 3);
    for_cases!(|e: E| { assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}")); }; E::Incomplete; E::BodyTooLarge; E::MalformedChunkSize; E::ChunkSizeOverflow; E::MalformedChunkExtension; E::MissingChunkTerminator; E::MalformedTrailer; E::TrailerFramingHeader; E::TrailerUnderscore; E::TrailerMalformedName; E::TrailerMalformedValue; E::FramingConflict; E::MalformedContentLength; E::OverheadTooLarge);
    assert!(core::mem::size_of::<SecureChunkedDecoder>() <= 104 && core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104 && core::mem::size_of::<SecureBodyDecoder>() < 144);
}

#[test]
fn followup_security_hardening_and_edges() {
    let (strict, lenient, mut scratch) = (C::new(), C::new().with_strict_no_underscores(false), [0u8; 512]);
    for name in "Content__Length C_o_n_t_e_n_t_L_e_n_g_t_h __________________Content_Length T_r_a_n_s_f_e_r_-_E_n_c_o_d_i_n_g H_o_s_t".split_whitespace().map(str::as_bytes) {
        let wire = [b"0\r\n".as_slice(), name, b": 5\r\n\r\n"].concat();
        eq!(framing_from_secure_headers([(name, b"5".as_slice())], 1, F::NoBody, &lenient) => Err(E::FramingConflict); framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (name, b"5")], 1, &lenient) => Err(E::FramingConflict); decode_secure_chunked_with(&wire, &lenient, |_| {}) => Err(E::TrailerFramingHeader); validate_trailers(&wire[3..wire.len() - 2], &lenient) => Err(E::TrailerFramingHeader); encode_chunk_end_with_trailers_config([(name, b"5".as_slice())], &lenient, None, &mut SliceSink::new(&mut scratch)) => Err(EE::ForbiddenTrailer));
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
    eq!(encode_chunk_end_with_trailers([(b"X-Ok".as_slice(), v280.as_slice()), (b"Age", b"1")], &mut sbuf) => Err(EE::ForbiddenTrailer); sbuf.as_slice() => b"PRE".as_slice(); encode_chunk_end_with_trailers([(b"X-Ok".as_slice(), v280.as_slice())], &mut ss) => Err(EE::SinkOverflow); ss.as_slice() => b"P:".as_slice(); decode_secure_chunked_with(&w33_ok, &strict, |_| {}) => Ok(w33_ok.len()); decode_secure_chunked_with(&w33, &strict, |_| {}) => Err(E::TrailerFramingHeader); decode_secure_chunked_in_place(&mut w33.clone(), &strict) => Err(E::TrailerFramingHeader); decode_secure_chunked_with(b"0\r\n\r\n", &z, |_| {}) => Ok(5); decode_secure_chunked_with(b"1\r\na\r\n0\r\n\r\n", &z, |_| {}) => Err(E::BodyTooLarge); decode_secure_chunked_with(b"0\r\nX-A: 1\r\n\r\n", &z, |_| {}) => Err(E::MalformedTrailer));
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
        eq!(do_step!(b"5\r\nhello") => Ok(Step::Data { data: b"hello", consumed: 8 }); do_step!(b"\r\n5\r\nworld") => Ok(Step::Data { data: b"world", consumed: 10 }); do_step!(b"\r\n0\r\n\r\nNEXT") => Ok(Step::End { trailers: &[], consumed: 7 }); if use_bd { (bd.is_done(), bd.total_decoded(), bd.wire_read()) } else { (cd.is_done(), cd.total_decoded(), cd.wire_read()) } => (true, 10, 25));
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
fn secure_hardening_latching_and_o1_obfuscated_lookup() {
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
    let (d101, d_conn, wire) = (
        SecureBodyDecoder::from_response_headers(empty_hdrs, 1, 101, M::Other, strict).unwrap(),
        SecureBodyDecoder::from_response_headers(empty_hdrs, 1, 200, M::Connect, strict).unwrap(),
        b"3\r\nabc\r\n0\r\nContent-Digest: sha-256=:ok:\r\n\r\n",
    );
    let (body, pos, trls) = drive_trl(&mut SecureBodyDecoder::new(F::Chunked, strict).unwrap(), wire, 4, |d, b, cb| d.step_with_trailers(b, cb));
    eq!(framing_from_secure_headers([(b"C_o_o_k_i_e".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient) => Ok(F::NoBody); framing_from_secure_headers([(b"___".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient) => Ok(F::NoBody); validate_trailers(b"___: 1\r\n", &lenient) => Ok(()); validate_trailers(b"X_Very_Long_Custom_Trailer_Name_Exceeding_24_Chars: 1\r\n", &lenient) => Ok(()); d101.framing() => F::NoBody; d101.can_keep_alive() => false; d_conn.framing() => F::NoBody; d_conn.can_keep_alive() => false; pos => wire.len(); body.as_slice() => b"abc".as_slice(); trls => vec![(b"Content-Digest".to_vec(), b"sha-256=:ok:".to_vec())]);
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
    eq!(framing_from_secure_headers(&custom_req, 1, F::NoBody, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_headers(pair_req, 1, F::NoBody, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_request_headers(&custom_req, 1, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_request_headers(pair_req, 1, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_response_headers(&custom_req, 1, 200, M::Other, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_response_headers(pair_req, 1, 200, M::Other, &cfg) => Ok(F::ContentLength(9)); framing_from_secure_response_headers(&custom_req, 1, 200, M::Head, &cfg) => Ok(F::NoBody));
    let (mut raw, empty_trl) = ([0u8; 64], [(&b""[..], &b""[..]); 0]);
    let mut sink = SliceSink::new(&mut raw);
    for framing in [F::NoBody, F::ContentLength(0), F::CloseDelimited] {
        let mut be = SecureBodyEncoder::new(framing);
        eq!(be.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], &mut sink) => Err(EE::InvalidFraming); be.finish_with_allowed_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], &[b"X-Digest"], &mut sink) => Err(EE::InvalidFraming); be.is_finished() => false; be.finish_with_trailers(empty_trl, &mut sink) => Ok(0); be.is_finished() => true);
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
    eq!(decode_secure_chunked_with(ok8, &small_name, |_| {}) => Ok(ok8.len()); validate_trailers(&ok8[3..ok8.len() - 2], &small_name) => Ok(()); drive_ch(ok8, small_name, 5).unwrap().1 => ok8.len(); drive_ip(ok8, small_name, 5).unwrap().1 => ok8.len(); validate_trailers(&bad9[3..bad9.len() - 2], &small_name) => Err(E::TrailerMalformedName); SecureTrailerIter::new(&bad9[3..bad9.len() - 2], small_name).next() => Some(Err(E::TrailerMalformedName)); encode_chunk_end_with_trailers_config([(b"X-Name08".as_slice(), b"v".as_slice())], &small_name, None, &mut SliceSink::new(&mut enc_buf)) => Ok(18); encode_chunk_end_with_trailers_config([(b"X-Name009".as_slice(), b"v".as_slice())], &small_name, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::InvalidTrailerName); ChunkedEncoder::with_config(small_name).finish_with_trailers([(b"X-Name009".as_slice(), b"v".as_slice())], &mut SliceSink::new(&mut enc_buf)) => Err(EE::InvalidTrailerName); framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Name08", b"1")], 1, &small_name) => Ok(F::NoBody); framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Name009", b"1")], 1, &small_name) => Err(E::FramingConflict); decode_secure_chunked_with(&w300, &big_name, |_| {}) => Ok(w300.len()); validate_trailers(&w300[3..w300.len() - 2], &big_name) => Ok(()); drive_ch(&w300, big_name, 17).unwrap().1 => w300.len(); encode_chunk_end_with_trailers_config([(n300.as_slice(), b"v".as_slice())], &big_name, None, &mut SliceSink::new(&mut enc_buf)) => Ok(310); encode_chunk_end_with_trailers_config([(n301.as_slice(), b"v".as_slice())], &big_name, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::InvalidTrailerName); encode_chunk_end_with_trailers_config([(b"X".as_slice(), b"v".as_slice())], &zero_name, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::InvalidTrailerName); decode_secure_chunked_with(line35_wire, &C::new().with_max_trailer_line(33), |_| {}) => Ok(line35_wire.len()); decode_secure_chunked_with_trailer_cb(line35_wire, &C::new().with_max_trailer_line(33), |_| {}, |_| seen_cb += 1) => Ok(line35_wire.len()); seen_cb => 1; validate_trailers(b"X-A: 1234\n", &lf9) => Ok(()); validate_trailers(b"X-A: 1234\r\n", &lf9) => Ok(()); validate_trailers(b"X-A: 12345\n", &lf9) => Err(E::MalformedTrailer); validate_trailers(b"X-A: 12345\r\n", &lf9) => Err(E::MalformedTrailer));
    let mut sink = SliceSink::new(&mut enc_buf);
    eq!(encode_chunk_end_with_trailers_config([(b"X-A".as_slice(), b"123".as_slice())], &lim8, None, &mut sink) => Ok(15); sink.as_slice() => b"0\r\nX-A: 123\r\n\r\n".as_slice(); decode_secure_chunked_with(sink.as_slice(), &lim8, |_| {}) => Ok(15); validate_trailers(b"X-A: 123\r\n", &lim8) => Ok(()); drive_ch(sink.as_slice(), lim8, 1).unwrap().2.as_slice() => b"X-A: 123\r\n".as_slice(); drive_ip(sink.as_slice(), lim8, 1).unwrap().2.as_slice() => b"X-A: 123\r\n".as_slice());
    for tight in [lim7, lim6] {
        all_err(b"0\r\nX-A: 123\r\n\r\n", tight, E::MalformedTrailer);
        eq!(encode_chunk_end_with_trailers_config([(b"X-A".as_slice(), b"123".as_slice())], &tight, None, &mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer); BodyEncoder::with_config(F::Chunked, tight).finish_with_trailers([(b"X-A".as_slice(), b"123".as_slice())], &mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer); validate_trailers(b"X-A: 123\r\n", &tight) => Err(E::MalformedTrailer));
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
    eq!(serr => E::OverheadTooLarge; sdec.step_with_trailers(b"0\r\n\r\n", |_| panic!("latched error must not invoke callback")) => Err(E::OverheadTooLarge); decode_secure_chunked_with(ok8, &cfg8, |_| {}) => Ok(ok8.len()); drive_ch(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice(); drive_ip(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice(); SecureTrailerIter::new(b"X-Ok: 1\r\nX-Ctl: \x01\r\n", cfg).collect::<Result<Vec<_>, _>>() => Err(E::TrailerMalformedValue));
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
fn secure_budgets_o1_allowlist_size_hint_keepalive_and_resumable() {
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
    eq!(def.max_total_ext_bytes => 16 * 1024; def.max_total_trailer_bytes => 16 * 1024; decode_secure_chunked_with(ext_ok, &cfg_ext, |_| {}) => Ok(ext_ok.len()); decode_secure_chunked_with(trl_ok, &cfg_trl, |_| {}) => Ok(trl_ok.len()); validate_trailers(&trl_ok[3..trl_ok.len() - 2], &cfg_trl) => Ok(()); validate_trailers(&trl_bad[3..trl_bad.len() - 2], &cfg_trl) => Err(E::MalformedTrailer); SecureTrailerIter::new(&trl_bad[3..trl_bad.len() - 2], cfg_trl).collect::<Result<Vec<_>, _>>() => Err(E::MalformedTrailer); TrailerAllowlist::try_from_slice(&too_many) => Err(EE::ForbiddenTrailer); ChunkedEncoder::with_config(def).finish_with_allowed_trailers([(b"Content-Length".as_slice(), b"5".as_slice())], &[b"Content-Length"], &mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer); ChunkedEncoder::with_config(def).with_compiled_allowlist(allow_forb).resumable_trailers(&forb_pair).unwrap().step(&mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer); BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow).resumable_trailers(&blocked_pair).unwrap().step(&mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer); BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow).resumable_trailers(&over_budget_pairs).unwrap().step(&mut SliceSink::new(&mut enc_buf)) => Err(EE::ForbiddenTrailer));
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
        eq!(senc.is_finished() => true; senc.size_hint().exact() => Some(0); wire.as_slice() => b"2\r\nhi\r\n0\r\nETag: 12\r\nX-Sig: ab\r\n\r\n".as_slice(); decode_secure_chunked_with_trailer_cb(&wire, &cfg_trl, |_| {}, |t| got.push((t.name.to_vec(), t.value.to_vec()))) => Ok(wire.len()); got => vec![(b"ETag".to_vec(), b"12".to_vec()), (b"X-Sig".to_vec(), b"ab".to_vec())]);
    }
    let s1 = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", b"close")], 1, def).unwrap();
    eq!(s1.can_keep_alive() => false; s1.size_hint().exact() => Some(0); SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", b"keep-alive")], 0, def).unwrap().can_keep_alive() => true; SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice())], 0, def).unwrap().can_keep_alive() => false; SecureBodyDecoder::from_response_headers([(b"Connection".as_slice(), b"close".as_slice())], 1, 204, M::Other, def).unwrap().can_keep_alive() => false; SecureBodyDecoder::from_response_headers([(b"Connection".as_slice(), b"keep-alive".as_slice())], 0, 204, M::Other, def).unwrap().can_keep_alive() => true);
}

#[test]
fn secure_parity_allowlist_overflow_inplace_and_expect100() {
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
    eq!(SecureEncodePolicy::new(def).try_with_trailer_allowlist(TOO_MANY) => Err(EE::ForbiddenTrailer); ChunkedEncoder::with_config(def).try_with_trailer_allowlist(TOO_MANY).map(|_| ()) => Err(EE::ForbiddenTrailer); BodyEncoder::with_config(F::Chunked, def).try_with_trailer_allowlist(TOO_MANY).map(|_| ()) => Err(EE::ForbiddenTrailer); ChunkedEncoder::with_config(def).with_trailer_allowlist(WITH_ETAG).finish_with_trailers([(b"ETag".as_slice(), b"1".as_slice())], &mut SliceSink::new(&mut buf2)) => Err(EE::ForbiddenTrailer); rt.step(&mut s) => Err(EE::ForbiddenTrailer); s.as_slice().len() => 0; rt.wire_written() => 0);
    let (trl_wire, ip_wire) = (b"0\r\nX-A: 1234567890\r\nX-B: 1234567890\r\n\r\n", b"5\r\nhello\r\n0\r\nETag: 1111111111\r\nX-Two: 2222222222\r\n\r\n");
    for win in [1usize, 4, 9, usize::MAX] {
        eq!(drive_ch(trl_wire, C::new().with_max_trailer_line(14), win) => Err(E::MalformedTrailer); drive_ch(trl_wire, C::new().with_max_total_trailer_bytes(30), win) => Err(E::MalformedTrailer));
    }
    eq!(drive_ip_trl(ip_wire, def, 20) => (b"hello".to_vec(), ip_wire.len(), vec![(b"ETag".to_vec(), b"1111111111".to_vec()), (b"X-Two".to_vec(), b"2222222222".to_vec())]); SecureInPlaceChunkedDecoder::new(def).step_with_trailers(&mut b"0\r\nContent-Length: 1\r\n\r\n".to_vec(), |_| {}) => Err(E::TrailerFramingHeader));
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
    assert_eq!((KnownHeader::COUNT, KnownHeader::XForwardedProto.index()), (70, 64));
    for kh in KnownHeader::ALL {
        let (via_known, via_slice) = (TrailerAllowlist::empty().with_known(kh), TrailerAllowlist::try_from_slice(&[kh.as_bytes()]).unwrap());
        let upper: Vec<u8> = kh.as_bytes().iter().map(u8::to_ascii_uppercase).collect();
        eq!(via_known => via_slice; via_known.contains(kh.as_bytes()) => true; via_known.contains(&upper) => true);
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
    let (empty1, empty2) = (parse_trailer_header(b"").unwrap(), TrailerAllowlist::from_trailer_header(b" , \t , ").unwrap());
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
        let obf: Vec<u8> = forb.iter().map(|&b| if b == b'-' { b'_' } else { b }).collect();
        eq!(parse_trailer_header(forb) => Err(E::TrailerFramingHeader); parse_trailer_header(&obf) => Err(E::TrailerFramingHeader));
    }
    for obf in [b"Content_Length".as_slice(), b"H_o_s_t", b"T_r_a_i_l_e_r"] {
        assert_eq!(parse_trailer_header(obf), Err(E::TrailerFramingHeader));
    }
    let mut a16 = parse_trailer_header(b"X-01, X-02, X-03, X-04, X-05, X-06, X-07, X-08, X-09, X-10, X-11, X-12, X-13, X-14, X-15, X-16, x-01, X-16, ETag, X-Forwarded-Proto").unwrap();
    assert!(a16.contains(b"x-01") && a16.contains(b"X-16") && a16.contains(b"etag") && a16.contains(b"X-Forwarded-Proto"));
    assert_eq!(a16.extend_from_trailer_header(b"X-17"), Err(E::MalformedTrailer));
    assert!(a16.is_overflowed() && !a16.contains(b"X-01") && !a16.contains(b"ETag") && a16.extend_from_trailer_header(b"ETag") == Err(E::MalformedTrailer));
    let (acfg, ok_wire, ok_trl) =
        (cfg.with_trailer_allowlist(&parsed), b"5\r\nhello\r\n0\r\nX-Digest: sha256=ok\r\nX-Forwarded-Proto: https\r\nETag: \"v1\"\r\n\r\n", b"X-Digest: sha256=ok\r\nX-Forwarded-Proto: https\r\nETag: \"v1\"\r\n");
    let (mut cb_trls, mut ip_ok) = (Vec::new(), ok_wire.to_vec());
    let ip_res = acfg.decode_chunked_in_place(&mut ip_ok).unwrap();
    eq!(validate_trailers_with_allowlist(ok_trl, &cfg, &parsed) => Ok(()); acfg.validate_trailers(ok_trl) => Ok(()); acfg.decode_chunked_with(ok_wire, |_| {}) => Ok(ok_wire.len()); acfg.decode_chunked_with_trailers(ok_wire, |_| {}).unwrap().trailers => ok_trl.as_slice(); acfg.decode_chunked_with_trailer_cb(ok_wire, |_| {}, |t| cb_trls.push((t.name.to_vec(), t.value.to_vec()))) => Ok(ok_wire.len()); cb_trls => vec![(b"X-Digest".to_vec(), b"sha256=ok".to_vec()), (b"X-Forwarded-Proto".to_vec(), b"https".to_vec()), (b"ETag".to_vec(), b"\"v1\"".to_vec())]; ip_res.body(&ip_ok) => b"hello".as_slice(); ip_res.trailers(&ip_ok) => ok_trl.as_slice(); acfg.trailer_iter(ok_trl).collect::<Result<Vec<_>, _>>().unwrap().len() => 3; acfg.trailer_iter(ok_trl).fold(0usize, |acc, r| acc + usize::from(r.is_ok())) => 3);
    let (undeclared_wire, undeclared_trl) = (b"5\r\nhello\r\n0\r\nX-Digest: sha256=ok\r\nX-Unexpected: 1\r\n\r\n", b"X-Digest: sha256=ok\r\nX-Unexpected: 1\r\n");
    for win in [1usize, 7, usize::MAX] {
        eq!(drive_ch(ok_wire, acfg, win).unwrap() => (b"hello".to_vec(), ok_wire.len(), ok_trl.to_vec()); drive_ip(ok_wire, acfg, win).unwrap() => (b"hello".to_vec(), ok_wire.len(), ok_trl.to_vec()); drive_ch(undeclared_wire, acfg, win) => Err(E::TrailerNotAllowed); drive_ip(undeclared_wire, acfg, win) => Err(E::TrailerNotAllowed));
    }
    let (mut cd_bad, mut bd_bad, mut ip_bad) = (acfg.chunked_decoder(), acfg.body_decoder(Framing::Chunked).unwrap(), acfg.in_place_chunked_decoder());
    eq!(validate_trailers_with_allowlist(undeclared_trl, &cfg, &parsed) => Err(E::TrailerNotAllowed); acfg.validate_trailers(undeclared_trl) => Err(E::TrailerNotAllowed); acfg.trailer_iter(undeclared_trl).collect::<Result<Vec<_>, _>>() => Err(E::TrailerNotAllowed); acfg.decode_chunked_with(undeclared_wire, |_| {}) => Err(E::TrailerNotAllowed); acfg.decode_chunked_with_trailers(undeclared_wire, |_| {}) => Err(E::TrailerNotAllowed); acfg.decode_chunked_with_trailer_cb(undeclared_wire, |_| {}, |_| {}) => Err(E::TrailerNotAllowed); acfg.decode_chunked_in_place(&mut undeclared_wire.to_vec()) => Err(E::TrailerNotAllowed); cd_bad.step(undeclared_wire) => Ok(Step::Data { data: b"hello", consumed: 10 }); cd_bad.step(&undeclared_wire[10..]) => Err(E::TrailerNotAllowed); cd_bad.step(b"0\r\n\r\n") => Err(E::TrailerNotAllowed); bd_bad.step(undeclared_wire) => Ok(Step::Data { data: b"hello", consumed: 10 }); bd_bad.step(&undeclared_wire[10..]) => Err(E::TrailerNotAllowed); bd_bad.is_errored() => true; ip_bad.step(&mut undeclared_wire.to_vec()) => Err(E::TrailerNotAllowed));
    let allow_forb = TrailerAllowlist::try_from_slice(&[b"Content-Length".as_slice(), b"X_Custom"]).unwrap();
    let (fcfg, lcfg, ocfg, ncfg) = (cfg.with_trailer_allowlist(&allow_forb), lenient.with_trailer_allowlist(&allow_forb), cfg.with_trailer_allowlist(&a16), cfg.with_optional_trailer_allowlist(None));
    eq!(fcfg.validate_trailers(b"Content-Length: 5\r\n") => Err(E::TrailerFramingHeader); fcfg.validate_trailers(b"X_Custom: 1\r\n") => Err(E::TrailerUnderscore); lcfg.validate_trailers(b"X_Custom: 1\r\n") => Ok(()); lcfg.validate_trailers(b"X_Other: 1\r\n") => Err(E::TrailerNotAllowed); acfg.validate_trailers(b"X-Unexpected: a\x01b\r\n") => Err(E::TrailerMalformedValue); ocfg.validate_trailers(b"ETag: \"v1\"\r\n") => Err(E::TrailerNotAllowed); ncfg.validate_trailers(undeclared_trl) => Ok(()); ncfg.decode_chunked_with(undeclared_wire, |_| {}) => Ok(undeclared_wire.len()));
}

mod secure_expect_and_io_ergonomics {
    use marbhttp_body_secure::{framing_from_secure_request_headers, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, Step};
    #[test]
    fn secure_expect_417_and_keep_alive_reset_latching() {
        let cfg = SecureBodyConfig::new();
        let bad = [(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"4".as_slice()), (b"Expect".as_slice(), b"unknown-token".as_slice())];
        assert_eq!((framing_from_secure_request_headers(bad, 1, &cfg), SecureBodyDecoder::from_request_headers(bad, 1, cfg).unwrap_err()), (Err(SecureBodyError::ExpectationFailed), SecureBodyError::ExpectationFailed));
        let mut dec =
            SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"3".as_slice()), (b"Expect".as_slice(), b"100-continue".as_slice())], 1, cfg)
                .unwrap();
        assert!(dec.expects_100_continue() && dec.step(b"abc") == Ok(Step::Data { data: b"abc", consumed: 3 }) && dec.is_done());
        assert_eq!((dec.reset_from_request_headers(bad, 1), dec.is_errored(), dec.step(b"x")), (Err(SecureBodyError::ExpectationFailed), true, Err(SecureBodyError::ExpectationFailed)));
    }

    #[cfg(feature = "std")]
    mod std_secure_io_tests {
        use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyEncoder, SecureBodyReader};
        use std::io::{Cursor, ErrorKind, Read, Write};

        #[test]
        fn secure_body_writer_and_reader_roundtrip_and_forbidden_trailer_guard() {
            let mut w_bad = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new());
            w_bad.write_all(b"hello").unwrap();
            assert_eq!(w_bad.finish_with_trailers([(b"Host".as_slice(), b"evil.com".as_slice())]).unwrap_err().kind(), ErrorKind::InvalidInput);
            let mut w_ok = SecureBodyEncoder::new(Framing::Chunked).into_writer(Vec::new());
            w_ok.write_all(b"secure ").unwrap();
            w_ok.write_all(b"stream").unwrap();
            let wire = w_ok.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256=abc".as_slice())]).unwrap();
            let mut reader = SecureBodyReader::<_, 32>::new(Cursor::new(wire), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
            let mut decoded = Vec::new();
            reader.read_to_end(&mut decoded).unwrap();
            assert!(decoded == b"secure stream" && reader.decoder().is_done());
        }
    }
}

mod secure_trailer_drain_and_io_guards {
    use marbhttp_body_secure::{decode_secure_chunked_with, validate_trailers, DrainStep, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureFraming, SecureTrailerIter};
    #[test]
    fn secure_truncated_malformed_trailers_and_htab_simd() {
        let cfg = SecureBodyConfig::new();
        for bad in [&b"0\r\nfoo\r"[..], b"0\r\n:bar\r"] {
            assert_eq!((decode_secure_chunked_with(bad, &cfg, |_| {}), SecureChunkedDecoder::new(cfg).step(bad)), (Err(SecureBodyError::MalformedTrailer), Err(SecureBodyError::MalformedTrailer)));
        }
        let good = format!("X-Good: a\t{}\tb\r\n", "v".repeat(128));
        assert_eq!(validate_trailers(good.as_bytes(), &cfg), Ok(()));
        let collected: Vec<_> = SecureTrailerIter::new(good.as_bytes(), cfg).map(|r| r.unwrap()).collect();
        assert!(collected.len() == 1 && collected[0].name == b"X-Good");
        assert_eq!(validate_trailers(format!("X-Bad: a\t{}\x07b\r\n", "v".repeat(64)).as_bytes(), &cfg), Err(SecureBodyError::TrailerMalformedValue));
    }

    #[test]
    fn secure_body_decoder_cl_drain_and_collect_bounded() {
        let cfg = SecureBodyConfig::new().with_max_body(32);
        let mut d = SecureBodyDecoder::new(SecureFraming::ContentLength(6), cfg).unwrap();
        assert_eq!((d.drain(b"abcdef", 4), d.drain(b"ef", 4), d.is_done()), (Ok(DrainStep::LimitExceeded { consumed: 4 }), Ok(DrainStep::Done { consumed: 2 }), true));
        #[cfg(feature = "alloc")]
        {
            use marbhttp_body_secure::collect_secure_body_bounded;
            let (col, n) = collect_secure_body_bounded(SecureFraming::Chunked, b"3\r\nabc\r\n0\r\nX-Check: 1\r\n\r\n", cfg).unwrap();
            assert_eq!((col.body.as_slice(), n, col.trailers.len()), (b"abc".as_slice(), 25, 1));
            assert_eq!(collect_secure_body_bounded(SecureFraming::Chunked, b"0\r\nHost: evil\r\n\r\n", cfg), Err(SecureBodyError::TrailerFramingHeader));
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn secure_body_reader_bufread_and_into_parts() {
        use marbhttp_body_secure::SecureBodyReader;
        use std::io::{BufRead, Cursor};
        let mut r = SecureBodyReader::<_, 4096>::new(Cursor::new(&b"4\r\nfoo\n\r\n0\r\n\r\nNEXT"[..]), SecureBodyDecoder::new(SecureFraming::Chunked, SecureBodyConfig::new()).unwrap());
        let mut line = String::new();
        assert_eq!((r.read_line(&mut line).unwrap(), line.as_str()), (4, "foo\n"));
        assert_eq!((r.read_line(&mut line).unwrap(), r.remaining_wire()), (0, b"NEXT".as_slice()));
        let (_, dec, rem, trls) = r.into_parts();
        assert!(dec.is_done() && rem == b"NEXT" && trls.is_empty());
    }

    #[test]
    fn secure_slow_trailer_validation_precedence() {
        let tcfg = SecureBodyConfig::new().with_max_trailer_line(32);
        for (raw, exp) in [
            (b"Host: a\x01\r\n".as_slice(), SecureBodyError::TrailerFramingHeader),
            (b"X_Bad: a\x01\r\n", SecureBodyError::TrailerUnderscore),
            (b"X Bad: a\x01\r\n", SecureBodyError::TrailerMalformedName),
            (b"X-Ok: a\x01\r\n", SecureBodyError::TrailerMalformedValue),
        ] {
            assert_eq!(validate_trailers(raw, &tcfg), Err(exp));
        }
        for (raw, exp) in [(b"0\r\nX-Ok: a\x01".as_slice(), SecureBodyError::Incomplete), (b"0\r\nX-Ok: a\x01\r", SecureBodyError::Incomplete), (b"0\r\nX-Ok: a\x01\rx", SecureBodyError::MalformedTrailer)] {
            assert_eq!(decode_secure_chunked_with(raw, &tcfg, |_| {}), Err(exp));
        }
    }
}

mod secure_long_hex_overhead_and_short_trailer_guards {
    use marbhttp_body_secure::{validate_trailers, Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureTrailerIter};
    #[test]
    fn secure_chunked_long_hex_varied_and_overhead_limits() {
        let (big, cfg, mut eager) = (vec![b'z'; 0x10003], SecureBodyConfig::new().with_max_body(1 << 20), Vec::new());
        let wire = [b"10003;e=1\r\n".as_slice(), &big, b"\r\n0000000000000004\r\ntest\r\n0\r\n\r\n"].concat();
        assert_eq!((cfg.with_optional_trailer_allowlist(None).decode_chunked_with(&wire, |d| eager.extend_from_slice(d)).unwrap(), eager.len()), (wire.len(), big.len() + 4));
        for step_sz in [7, 1024, wire.len()] {
            let (mut dec, mut bdec) = (SecureChunkedDecoder::new(cfg), SecureBodyDecoder::new(Framing::Chunked, cfg).unwrap());
            assert_eq!(crate::common::check_split(&mut dec, &wire, step_sz, SecureChunkedDecoder::step, SecureChunkedDecoder::wire_read, SecureChunkedDecoder::is_done), eager);
            assert_eq!(crate::common::check_split(&mut bdec, &wire, step_sz, SecureBodyDecoder::step, SecureBodyDecoder::wire_read, SecureBodyDecoder::is_done), eager);
        }
        let ovh_cfg = SecureBodyConfig::new().with_max_extension(2048).with_max_total_ext_bytes(200_000).with_max_body(1 << 20);
        let ovh_wire = [format!("1;a={}\r\nx\r\n", "b".repeat(1000)).repeat(120).into_bytes(), b"0\r\n\r\n".to_vec()].concat();
        assert_eq!(crate::common::drive_ch(&ovh_wire, ovh_cfg, ovh_wire.len()), Err(SecureBodyError::OverheadTooLarge));
    }

    #[test]
    fn secure_short_trailers_validation() {
        let (cfg, short_trls) = (SecureBodyConfig::new(), b"a: 1\r\nx-b: 2\r\nx-16-byte-hdr: val\r\n");
        assert_eq!(
            (validate_trailers(short_trls, &cfg), SecureTrailerIter::new(short_trls, cfg).collect::<Result<Vec<_>, _>>().unwrap().len(), validate_trailers(b"a: 1\x7f\r\n", &cfg)),
            (Ok(()), 3, Err(SecureBodyError::TrailerMalformedValue))
        );
    }
}

#[path = "../../marbhttp-body/tests/common/hash.rs"]
mod hash_util;

mod secure_chunked_trailer_and_hash_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body_secure::{validate_trailers, SecureAllowlistConfig, SecureBodyConfig, SecureBodyError, SecureEncodePolicy, TrailerAllowlist};
    use marbhttp_header_secure::is_forbidden_trailer_name;

    #[test]
    fn secure_avx2_trailer_straddle_boundaries_16_to_68_bytes() {
        let cfg = SecureBodyConfig::new();
        crate::common::assert_avx2_trailer_straddle(
            cfg,
            &[0x00, 0x01, 0x07, 0x1F, 0x7F],
            SecureBodyError::TrailerMalformedValue,
            &[(b"Content-Length: 10", SecureBodyError::TrailerFramingHeader), (b"X-Second: bad\x7fval", SecureBodyError::TrailerMalformedValue)],
            |b| assert_eq!(validate_trailers(b, &cfg), Ok(())),
            |b, e| assert_eq!(validate_trailers(b, &cfg), Err(e)),
        );
    }

    #[test]
    fn forbidden_known_mask_matches_is_forbidden_trailer_name_for_all_known_headers() {
        let cfg = SecureBodyConfig::new();
        for h in marbhttp_header_secure::KnownHeader::ALL {
            let (name, block) = (h.as_bytes(), [h.as_bytes(), b": 1\r\n"].concat());
            let (wire, allow) = ([b"0\r\n".as_slice(), &block, b"\r\n"].concat(), TrailerAllowlist::empty().with_known(h));
            let acfg = cfg.with_trailer_allowlist(&allow);
            assert_eq!(h.is_forbidden_trailer(), is_forbidden_trailer_name(name), "is_forbidden_trailer parity for {h:?}");
            if is_forbidden_trailer_name(name) {
                assert_eq!(
                    (validate_trailers(&block, &cfg), TrailerAllowlist::from_trailer_header(name), marbhttp_body::ChunkedDecoder::new(acfg).step(&wire)),
                    (Err(SecureBodyError::TrailerFramingHeader), Err(SecureBodyError::TrailerFramingHeader), Err(SecureBodyError::TrailerFramingHeader)),
                    "forbidden {h:?}"
                );
            } else {
                assert_eq!(
                    (validate_trailers(&block, &cfg), TrailerAllowlist::from_trailer_header(name), marbhttp_body::ChunkedDecoder::new(acfg).step(&wire)),
                    (Ok(()), Ok(allow), Ok(marbhttp_body::Step::End { trailers: &block, consumed: wire.len() })),
                    "allowed {h:?}"
                );
            }
        }
        for name in [b"keep-alive".as_slice(), b"proxy-connection", b"warning", b"authentication-info", b"proxy-authentication-info"] {
            assert!(is_forbidden_trailer_name(name));
            assert_eq!((validate_trailers(&[name, b": 1\r\n"].concat(), &cfg), TrailerAllowlist::from_trailer_header(name)), (Err(SecureBodyError::TrailerFramingHeader), Err(SecureBodyError::TrailerFramingHeader)));
        }
    }

    #[test]
    fn secure_body_types_implement_hash_eq_clone_debug() {
        assert_hash_eq(SecureBodyError::TrailerFramingHeader);
        assert_hash_eq(SecureBodyConfig::new());
        let allow = TrailerAllowlist::from_slice(&[b"x-digest"]);
        assert_hash_eq(allow);
        assert_hash_eq(SecureAllowlistConfig { config: SecureBodyConfig::new(), allowlist: Some(&allow) });
        let (pol_none, pol_empty) = (SecureEncodePolicy::new(SecureBodyConfig::new()), SecureEncodePolicy::new(SecureBodyConfig::new()).with_compiled_allowlist(TrailerAllowlist::empty()));
        assert_hash_eq(pol_none);
        assert_hash_eq(pol_empty);
        assert!(pol_none != pol_empty && core::mem::size_of::<SecureEncodePolicy>() <= 336);
    }

    #[test]
    fn secure_header_cap_uses_max_trailer_line_and_slow_trailer_single_pass() {
        use marbhttp_body_secure::{framing_from_secure_request_headers, Framing};
        let (small_cfg, v33, big_cfg, v9000) = (SecureBodyConfig::new().with_max_trailer_line(32), vec![b'a'; 33], SecureBodyConfig::new().with_max_trailer_line(10_000), vec![b'b'; 9000]);
        assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Val".as_slice(), v33.as_slice())], 1, &small_cfg), Err(SecureBodyError::FramingConflict));
        assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Val".as_slice(), &v33[..32])], 1, &small_cfg), Ok(Framing::NoBody));
        assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Big".as_slice(), v9000.as_slice())], 1, &big_cfg), Ok(Framing::NoBody));
        let us_cfg = SecureBodyConfig::new().with_strict_no_underscores(false);
        assert_eq!(
            (validate_trailers(b"X_First: ok\r\nX-Second: ok2\r\n", &us_cfg), validate_trailers(b"X_First: ok\r\nContent-Length: 5\r\n", &us_cfg), validate_trailers(b"X_First: bad\x01\r\nX-Second: ok\r\n", &us_cfg)),
            (Ok(()), Err(SecureBodyError::TrailerFramingHeader), Err(SecureBodyError::TrailerMalformedValue))
        );
    }

    #[test]
    fn compact_outbound_trailer_policies_size_and_enforcement() {
        use marbhttp_body_secure::{EncodeError, Framing, ResumableTrailerEncoder, SecureAllowlistEncodePolicy, SliceSink};
        assert!(core::mem::size_of::<SecureBodyConfig>() < 112 && core::mem::size_of::<SecureAllowlistEncodePolicy<'_>>() < 112);
        let (cfg, mut buf) = (SecureBodyConfig::new().with_max_trailers(2).with_max_trailer_name(16), [0u8; 128]);
        let (mut ce, mut sink) = (marbhttp_body::ChunkedEncoder::with_policy(cfg), SliceSink::new(&mut buf));
        assert_eq!(
            (
                ce.finish_with_trailers([(b"Content-Length".as_slice(), b"5".as_slice())], &mut sink),
                ce.finish_with_trailers([(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink),
                ce.finish_with_trailers([(b"X-Too-Long-Trailer-Name".as_slice(), b"1".as_slice())], &mut sink)
            ),
            (Err(EncodeError::ForbiddenTrailer), Err(EncodeError::ForbiddenTrailer), Err(EncodeError::InvalidTrailerName))
        );
        assert_eq!((ce.finish_with_trailers([(b"X-Ok".as_slice(), b"1".as_slice())], &mut sink), sink.as_slice()), (Ok(14), b"0\r\nX-Ok: 1\r\n\r\n".as_slice()));
        let (mut be, mut sink2) = (marbhttp_body::BodyEncoder::with_policy(Framing::Chunked, cfg), SliceSink::new(&mut buf));
        be.write(b"hi", &mut sink2).unwrap();
        assert_eq!(
            (be.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice()), (b"X-B", b"2"), (b"X-C", b"3")], &mut sink2), be.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut sink2)),
            (Err(EncodeError::ForbiddenTrailer), Ok(13))
        );
        let allow = TrailerAllowlist::from_slice(&[b"X-Digest"]);
        let pol = cfg.with_encode_allowlist(&allow);
        assert_hash_eq(pol);
        assert!(SecureAllowlistEncodePolicy::default().allowlist.is_none() && pol == SecureAllowlistEncodePolicy::with_allowlist(cfg, &allow));
        let (mut ce2, mut sink3) = (pol.chunked_encoder(), SliceSink::new(&mut buf));
        assert_eq!(
            (ce2.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut sink3), ce2.finish_with_trailers([(b"x-digest".as_slice(), b"sha256".as_slice())], &mut sink3), sink3.as_slice()),
            (Err(EncodeError::ForbiddenTrailer), Ok(23), b"0\r\nx-digest: sha256\r\n\r\n".as_slice())
        );
        let (mut be2, mut sink4) = (pol.body_encoder(Framing::Chunked), SliceSink::new(&mut buf));
        assert_eq!(
            (be2.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut sink4), be2.finish_with_trailers([(b"X-Digest".as_slice(), b"ok".as_slice())], &mut sink4)),
            (Err(EncodeError::ForbiddenTrailer), Ok(19))
        );
        let mut rte: ResumableTrailerEncoder<'_, SecureAllowlistEncodePolicy<'_>> = pol.resumable_trailers(&[(b"X-Other", b"1")]);
        assert_eq!(rte.write_to(&mut buf), Err(EncodeError::ForbiddenTrailer));
        let n = pol.resumable_trailers(&[(b"X-Digest", b"ok")]).write_to(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"0\r\nX-Digest: ok\r\n\r\n");
        let (opt_some, opt_none) = (cfg.with_optional_encode_allowlist(Some(&allow)), cfg.with_optional_encode_allowlist(None));
        assert!(opt_some == pol && opt_none.allowlist.is_none());
        let (mut ce_none, mut sink5) = (opt_none.chunked_encoder(), SliceSink::new(&mut buf));
        assert_eq!((ce_none.finish_with_trailers([(b"X-Any".as_slice(), b"1".as_slice())], &mut sink5), sink5.as_slice()), (Ok(15), b"0\r\nX-Any: 1\r\n\r\n".as_slice()));
    }

    #[test]
    fn finish_with_allowed_trailers_intersects_policy_and_fails_closed_on_overflow() {
        use marbhttp_body_secure::{EncodeError, Framing, SecureBodyEncoder, SecureChunkedEncoder, SliceSink};
        const TOO_MANY_17_NAMES: &[&[u8]] = &[b"X-A00", b"X-A01", b"X-A02", b"X-A03", b"X-A04", b"X-A05", b"X-A06", b"X-A07", b"X-A08", b"X-A09", b"X-A10", b"X-A11", b"X-A12", b"X-A13", b"X-A14", b"X-A15", b"X-A16"];
        static POLICY_ALLOW: &[&[u8]] = &[b"X-Alpha", b"X-Beta"];
        let (mut buf, rt) = ([0u8; 128], &[b"X-Beta".as_slice(), b"X-Gamma".as_slice()]);
        assert_eq!(
            SecureChunkedEncoder::new().with_trailer_allowlist(TOO_MANY_17_NAMES).finish_with_allowed_trailers([(b"ETag".as_slice(), b"1".as_slice())], &[b"ETag"], &mut SliceSink::new(&mut buf)),
            Err(EncodeError::ForbiddenTrailer)
        );
        assert_eq!(
            SecureBodyEncoder::new(Framing::Chunked).with_trailer_allowlist(TOO_MANY_17_NAMES).finish_with_allowed_trailers([(b"ETag".as_slice(), b"1".as_slice())], &[b"ETag"], &mut SliceSink::new(&mut buf)),
            Err(EncodeError::ForbiddenTrailer)
        );
        let mut ce = SecureChunkedEncoder::new().with_trailer_allowlist(POLICY_ALLOW);
        assert_eq!(
            (
                ce.finish_with_allowed_trailers([(b"X-Alpha".as_slice(), b"1".as_slice())], rt, &mut SliceSink::new(&mut buf)),
                ce.finish_with_allowed_trailers([(b"X-Gamma".as_slice(), b"1".as_slice())], rt, &mut SliceSink::new(&mut buf))
            ),
            (Err(EncodeError::ForbiddenTrailer), Err(EncodeError::ForbiddenTrailer))
        );
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!((ce.finish_with_allowed_trailers([(b"X-Beta".as_slice(), b"ok".as_slice())], rt, &mut sink), sink.as_slice()), (Ok(17), b"0\r\nX-Beta: ok\r\n\r\n".as_slice()));
        let mut be = SecureBodyEncoder::new(Framing::Chunked).with_trailer_allowlist(POLICY_ALLOW);
        assert_eq!(
            (
                be.finish_with_allowed_trailers([(b"X-Alpha".as_slice(), b"1".as_slice())], rt, &mut SliceSink::new(&mut buf)),
                be.finish_with_allowed_trailers([(b"X-Gamma".as_slice(), b"1".as_slice())], rt, &mut SliceSink::new(&mut buf))
            ),
            (Err(EncodeError::ForbiddenTrailer), Err(EncodeError::ForbiddenTrailer))
        );
        let mut sink2 = SliceSink::new(&mut buf);
        assert_eq!((be.finish_with_allowed_trailers([(b"X-Beta".as_slice(), b"ok".as_slice())], rt, &mut sink2), sink2.as_slice()), (Ok(17), b"0\r\nX-Beta: ok\r\n\r\n".as_slice()));

        // Wave 36a: empty trailer iterator fast path skips 320B TrailerAllowlist build when <= 16,
        // while still failing closed when allowlist overflows (> 16).
        let empty: [(&[u8], &[u8]); 0] = [];
        let mut s_empty = SliceSink::new(&mut buf);
        assert_eq!(marbhttp_body_secure::encode_chunk_end_with_trailers_config(empty, &marbhttp_body_secure::SecureBodyConfig::new(), Some(&[b"X-Ok".as_slice()]), &mut s_empty), Ok(5));
        assert_eq!(s_empty.as_slice(), b"0\r\n\r\n");
        assert_eq!(
            marbhttp_body_secure::encode_chunk_end_with_trailers_config(empty, &marbhttp_body_secure::SecureBodyConfig::new(), Some(TOO_MANY_17_NAMES), &mut SliceSink::new(&mut buf)),
            Err(EncodeError::ForbiddenTrailer)
        );
        assert_eq!(SecureChunkedEncoder::new().finish_with_allowed_trailers(empty, &[b"X-Ok"], &mut SliceSink::new(&mut buf)), Ok(5));
        assert_eq!(SecureChunkedEncoder::new().finish_with_allowed_trailers(empty, TOO_MANY_17_NAMES, &mut SliceSink::new(&mut buf)), Err(EncodeError::ForbiddenTrailer));
        assert_eq!(SecureBodyEncoder::new(Framing::Chunked).finish_with_allowed_trailers(empty, &[b"X-Ok"], &mut SliceSink::new(&mut buf)), Ok(5));
        assert_eq!(SecureBodyEncoder::new(Framing::Chunked).finish_with_allowed_trailers(empty, TOO_MANY_17_NAMES, &mut SliceSink::new(&mut buf)), Err(EncodeError::ForbiddenTrailer));
    }

    #[test]
    fn extend_from_trailer_header_is_atomic_on_error_and_fails_closed_on_overflow() {
        let mut allow = TrailerAllowlist::empty();
        assert_eq!(allow.extend_from_trailer_header(b"X-Good, Content-Length"), Err(SecureBodyError::TrailerFramingHeader));
        assert!(!allow.contains(b"X-Good") && !allow.is_overflowed());
        assert_eq!(allow.extend_from_trailer_header(b"X-Good, Bad Name"), Err(SecureBodyError::TrailerMalformedName));
        assert!(!allow.contains(b"X-Good") && !allow.is_overflowed());
        allow.extend_from_trailer_header(b"X-Existing").unwrap();
        assert_eq!(allow.extend_from_trailer_header(b"X-New, Host"), Err(SecureBodyError::TrailerFramingHeader));
        assert!(allow.contains(b"X-Existing") && !allow.contains(b"X-New") && !allow.is_overflowed());
        assert_eq!(allow.extend_from_trailer_header(b"X-01, X-02, X-03, X-04, X-05, X-06, X-07, X-08, X-09, X-10, X-11, X-12, X-13, X-14, X-15, X-16"), Err(SecureBodyError::MalformedTrailer));
        assert!(allow.is_overflowed() && !allow.contains(b"X-Existing") && !allow.contains(b"X-01"));
    }

    #[test]
    fn secure_encoder_wrappers_cover_all_encode_error_variants() {
        use marbhttp_body_secure::{EncodeError, Framing, RequestMethod, SecureBodyEncoder, SecureChunkedEncoder, SliceSink};
        let (mut tiny, mut buf, mut ce) = ([0u8; 4], [0u8; 64], SecureChunkedEncoder::new());
        assert_eq!(ce.write_chunk(b"hello", &mut SliceSink::new(&mut tiny)), Err(EncodeError::SinkOverflow));
        for (n, v, e) in [(b"Bad Name".as_slice(), b"v".as_slice(), EncodeError::InvalidTrailerName), (b"X-Ok", b"bad\r\n", EncodeError::InvalidTrailerValue), (b"Host", b"evil", EncodeError::ForbiddenTrailer)] {
            assert_eq!(ce.finish_with_trailers([(n, v)], &mut SliceSink::new(&mut buf)), Err(e));
        }
        assert_eq!((ce.finish(&mut SliceSink::new(&mut buf)), ce.write_chunk(b"x", &mut SliceSink::new(&mut buf))), (Ok(5), Err(EncodeError::AlreadyFinished)));
        let mut be = SecureBodyEncoder::new(Framing::ContentLength(4));
        assert_eq!(
            (be.write(b"12345", &mut SliceSink::new(&mut buf)), be.write(b"12", &mut SliceSink::new(&mut buf)), be.finish(&mut SliceSink::new(&mut buf))),
            (Err(EncodeError::LengthOverflow), Ok(2), Err(EncodeError::IncompleteBody))
        );
        assert_eq!((SecureBodyEncoder::for_response(1, 204, RequestMethod::Other, Some(5)), SecureBodyEncoder::for_request(0, None, true)), (Err(EncodeError::InvalidFraming), Err(EncodeError::InvalidFraming)));
    }

    #[test]
    fn short_trailer_long_names_and_max_trailer_name_cap_regressions() {
        use marbhttp_body_secure::{decode_secure_chunked_with, validate_trailers, validate_trailers_with_allowlist, SecureBodyConfig, SecureBodyError, SecureChunkedDecoder, SecureTrailerIter, Step, TrailerAllowlist};
        let cfg = SecureBodyConfig::new();
        for &(name, ok) in &[(b"Content-Signature".as_slice(), true), (b"X-Checksum-SHA256", true), (b"If-Modified-Since", false)] {
            let (line, wire) = ([name, b": ok\r\n"].concat(), [b"0\r\n".as_slice(), name, b": ok\r\n\r\n"].concat());
            if ok {
                assert_eq!((validate_trailers(&line, &cfg), decode_secure_chunked_with(&wire, &cfg, |_| {})), (Ok(()), Ok(wire.len())));
            } else {
                assert_eq!((validate_trailers(&line, &cfg), decode_secure_chunked_with(&wire, &cfg, |_| {})), (Err(SecureBodyError::TrailerFramingHeader), Err(SecureBodyError::TrailerFramingHeader)));
            }
        }
        assert_eq!(
            (validate_trailers(b"X-LongHeaderName_A: ok\r\n", &cfg), validate_trailers(b"Content-Signature: \x01\r\n", &cfg), validate_trailers(b"X-VeryLongNameNoC\r\nA: b\r\n", &cfg)),
            (Err(SecureBodyError::TrailerUnderscore), Err(SecureBodyError::TrailerMalformedValue), Err(SecureBodyError::MalformedTrailer))
        );
        let allow = TrailerAllowlist::from_slice(&[b"X-Allowed"]);
        for name_len in [257usize, 512, 2048, 8000] {
            let line = [&vec![b'x'; name_len][..], b": v\r\n"].concat();
            let wire = [b"0\r\n".as_slice(), &line, b"\r\n"].concat();
            assert_eq!(
                (validate_trailers(&line, &cfg), validate_trailers_with_allowlist(&line, &cfg, &allow), decode_secure_chunked_with(&wire, &cfg, |_| {}), SecureChunkedDecoder::new(cfg).step(&wire)),
                (Err(SecureBodyError::TrailerMalformedName), Err(SecureBodyError::TrailerMalformedName), Err(SecureBodyError::TrailerMalformedName), Err(SecureBodyError::TrailerMalformedName))
            );
            assert_eq!(SecureTrailerIter::new(&line, cfg).try_fold(0usize, |acc, r| r.map(|_| acc + 1)), Err(SecureBodyError::TrailerMalformedName));
        }
        assert_eq!((validate_trailers(&[&vec![b'x'; 256][..], b": ok\r\n"].concat(), &cfg), validate_trailers(b"X: 1\r\n", &cfg.with_max_trailer_name(0))), (Ok(()), Err(SecureBodyError::TrailerMalformedName)));
        assert_eq!(
            (
                validate_trailers(b"X-TooLongLineForMaxLine: 1\r\n", &cfg.with_max_trailer_name(usize::MAX).with_max_trailer_line(16)),
                validate_trailers(b"X-NoColon\r\n", &cfg),
                SecureChunkedDecoder::new(cfg).step(b"0\r\nX-Partial")
            ),
            (Err(SecureBodyError::MalformedTrailer), Err(SecureBodyError::MalformedTrailer), Ok(Step::Incomplete { consumed: 3 }))
        );
    }

    #[test]
    fn fused_allowlist_classification_precedence_and_non_known_forbidden_parity() {
        use marbhttp_body_secure::{validate_trailers_with_allowlist, EncodeError, KnownHeader, SecureBodyConfig, SecureBodyError, SliceSink, TrailerAllowlist};
        use marbhttp_header_secure::{classify_known_header, is_forbidden_trailer_name};
        let (cfg, non_known_forbidden) = (SecureBodyConfig::new(), [b"Warning".as_slice(), b"Keep-Alive", b"Proxy-Connection", b"Authentication-Info", b"Proxy-Authentication-Info"]);
        let mut diff_count = 0usize;
        for name in super::all_forbidden() {
            assert!(is_forbidden_trailer_name(name));
            if classify_known_header(name).is_none() {
                assert!(non_known_forbidden.iter().any(|&k| k.eq_ignore_ascii_case(name)));
                diff_count += 1;
            }
        }
        assert_eq!(diff_count, 5);
        let (allow_empty, allow_with_forbidden) =
            (TrailerAllowlist::empty(), TrailerAllowlist::from_slice(&[b"Content-Length", b"Warning", b"Keep-Alive", b"Proxy-Connection", b"Authentication-Info", b"Proxy-Authentication-Info"]));
        for allow in [&allow_empty, &allow_with_forbidden] {
            let acfg = cfg.with_trailer_allowlist(allow);
            for &name in &[b"Content-Length".as_slice(), b"Warning", b"Keep-Alive", b"Proxy-Connection", b"Authentication-Info", b"Proxy-Authentication-Info"] {
                let (line, wire, mut buf) = ([name, b": 1\r\n"].concat(), [b"0\r\n".as_slice(), name, b": 1\r\n\r\n"].concat(), [0u8; 64]);
                assert_eq!(
                    (
                        validate_trailers_with_allowlist(&line, &cfg, allow),
                        acfg.decode_chunked_with(&wire, |_| {}),
                        acfg.trailer_iter(&line).next(),
                        cfg.with_encode_allowlist(allow).chunked_encoder().finish_with_trailers([(name, b"1".as_slice())], &mut SliceSink::new(&mut buf))
                    ),
                    (Err(SecureBodyError::TrailerFramingHeader), Err(SecureBodyError::TrailerFramingHeader), Some(Err(SecureBodyError::TrailerFramingHeader)), Err(EncodeError::ForbiddenTrailer))
                );
            }
        }
        let (allow_cl, mut buf) = (TrailerAllowlist::empty().with_known(KnownHeader::ContentLanguage), [0u8; 64]);
        assert_eq!(
            (
                validate_trailers_with_allowlist(b"Content-Language: en\r\n", &cfg, &allow_cl),
                cfg.with_trailer_allowlist(&allow_cl).decode_chunked_with(b"0\r\nContent-Language: en\r\n\r\n", |_| {}),
                cfg.with_encode_allowlist(&allow_cl).chunked_encoder().finish_with_trailers([(b"Content-Language".as_slice(), b"en".as_slice())], &mut SliceSink::new(&mut buf))
            ),
            (Ok(()), Ok(27), Ok(27))
        );
    }

    #[test]
    fn compact_secure_encoder_constructor_parity_and_sizes() {
        #[cfg(feature = "std")]
        use marbhttp_body_secure::CompactSecureBodyWriter;
        use marbhttp_body_secure::{CompactSecureBodyEncoder, CompactSecureChunkedEncoder, EncodeError, Framing, RequestMethod, SecureBodyConfig, SliceSink, TrailerAllowlist};
        let (cfg, allow, mut buf) = (SecureBodyConfig::new(), TrailerAllowlist::from_slice(&[b"X-Sig"]), [0u8; 64]);
        let pol = cfg.with_encode_allowlist(&allow);
        assert!(core::mem::size_of::<CompactSecureChunkedEncoder<'_>>() <= 96 && core::mem::size_of::<CompactSecureBodyEncoder<'_>>() <= 96);
        let mut ce: marbhttp_body::ChunkedEncoder<SecureBodyConfig> = cfg.chunked_encoder();
        assert_eq!(ce.finish_with_trailers([(b"X-Any".as_slice(), b"1".as_slice())], &mut SliceSink::new(&mut buf)), Ok(15));
        let mut be = cfg.for_response(1, 200, RequestMethod::Other, None).unwrap();
        assert_eq!(
            (be.framing(), be.finish_with_trailers([(b"Host".as_slice(), b"bad".as_slice())], &mut SliceSink::new(&mut buf)), cfg.for_request(1, Some(4), false).unwrap().framing()),
            (Framing::Chunked, Err(EncodeError::ForbiddenTrailer), Framing::ContentLength(4))
        );
        let trls = [(b"X-Ok".as_slice(), b"1".as_slice())];
        let mut rt = cfg.resumable_trailers(&trls);
        assert!(rt.write_to(&mut buf).unwrap() > 0 && rt.is_finished());
        let mut ace: CompactSecureChunkedEncoder<'_> = pol.chunked_encoder();
        let mut abe: CompactSecureBodyEncoder<'_> = pol.for_response(1, 200, RequestMethod::Other, None).unwrap();
        assert_eq!(
            (
                ace.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut SliceSink::new(&mut buf)),
                abe.finish_with_trailers([(b"X-Sig".as_slice(), b"ok".as_slice())], &mut SliceSink::new(&mut buf)),
                pol.for_request(1, None, true).unwrap().framing()
            ),
            (Err(EncodeError::ForbiddenTrailer), Ok(16), Framing::Chunked)
        );
        #[cfg(feature = "std")]
        {
            use std::io::Write;
            let (mut w, mut aw): (_, CompactSecureBodyWriter<'_, Vec<u8>>) = (cfg.body_writer(Vec::new(), Framing::Chunked), pol.body_writer(Vec::new(), Framing::Chunked));
            w.write_all(b"hi").unwrap();
            aw.write_all(b"hi").unwrap();
            assert_eq!(
                (w.finish_with_trailers([(b"X-Ok".as_slice(), b"1".as_slice())]).unwrap().as_slice(), aw.finish_with_trailers([(b"X-Sig".as_slice(), b"ok".as_slice())]).unwrap().as_slice()),
                (b"2\r\nhi\r\n0\r\nX-Ok: 1\r\n\r\n".as_slice(), b"2\r\nhi\r\n0\r\nX-Sig: ok\r\n\r\n".as_slice())
            );
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn secure_body_reader_trailers_spill_prefill_and_drain() {
        use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyReader};
        use std::io::{Cursor, ErrorKind, Read};
        let val = vec![b'x'; 8185];
        let wire = [b"2\r\nok\r\n0\r\nX-Sig: ".as_slice(), &val, b"\r\n\r\nNEXT"].concat();
        let mut reader: SecureBodyReader<_> = SecureBodyReader::new(Cursor::new(wire), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert!(out == b"ok" && reader.trailers() == [(b"X-Sig".to_vec(), val)]);
        let mut rem = reader.buffered().to_vec();
        let (mut inner, _) = reader.into_inner();
        inner.read_to_end(&mut rem).unwrap();
        assert_eq!(rem, b"NEXT");
        let mut rb: SecureBodyReader<_> = SecureBodyReader::new(Cursor::new(b"2\r\nhi\r\n0\r\nContent-Length: 5\r\n\r\n".as_slice()), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap());
        assert_eq!(rb.read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);
        let mut rd: SecureBodyReader<_> = SecureBodyReader::with_prefill(Cursor::new(b"0\r\n\r\nNEXT2".as_slice()), SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new()).unwrap(), b"4\r\ndata\r\n");
        assert!(rd.drain(64).unwrap() && rd.decoder().can_keep_alive() && rd.buffered() == b"NEXT2");
    }

    #[test]
    fn trailer_allowlist_o1_hash_table_8b_alignment_rollback_and_dual_compact_finish() {
        use marbhttp_body_secure::{CompactSecureBodyEncoder, CompactSecureChunkedEncoder, EncodeError, Framing, KnownHeader, SecureAllowlistEncodePolicy, SecureBodyConfig, SecureBodyError, SliceSink, TrailerAllowlist};
        assert!(
            core::mem::align_of::<TrailerAllowlist<'_>>() == core::mem::align_of::<u64>() && core::mem::size_of::<CompactSecureChunkedEncoder<'_>>() <= 96 && core::mem::size_of::<CompactSecureBodyEncoder<'_>>() <= 96
        );
        let names: [&[u8]; 16] = [
            b"X-Custom-00",
            b"X-Custom-01",
            b"X-Custom-02",
            b"X-Custom-03",
            b"X-Custom-04",
            b"X-Custom-05",
            b"X-Custom-06",
            b"X-Custom-07",
            b"X-Custom-08",
            b"X-Custom-09",
            b"X-Custom-10",
            b"X-Custom-11",
            b"X-Custom-12",
            b"X-Custom-13",
            b"X-Custom-14",
            b"X-Custom-15",
        ];
        let allow = TrailerAllowlist::try_from_slice(&names).unwrap();
        for &n in &names {
            let lower: Vec<u8> = n.iter().map(|b| b.to_ascii_lowercase()).collect();
            assert!(allow.contains(n) && allow.contains(&lower));
        }
        assert!(!allow.contains(b"X-Custom-16") && !allow.contains(b"X-Custom-99"));
        let mut base = TrailerAllowlist::from_trailer_header(b"X-One, X-Two, ETag").unwrap();
        let snapshot = base;
        assert_eq!((base.extend_from_trailer_header(b"X-Three, X-Four, Host"), base), (Err(SecureBodyError::TrailerFramingHeader), snapshot));
        assert_hash_eq(base);
        assert_eq!((base.extend_from_trailer_header(b"X-Three, Bad Name"), base), (Err(SecureBodyError::TrailerMalformedName), snapshot));
        assert!(base.contains(b"x-one") && base.contains(b"x-two") && base.contains(b"etag") && !base.contains(b"x-three"));
        let (policy_allow, runtime_allow) =
            (TrailerAllowlist::from_slice(&[b"X-Shared", b"X-Only-Policy"]).with_known(KnownHeader::ETag), TrailerAllowlist::from_slice(&[b"X-Shared", b"X-Only-Runtime"]).with_known(KnownHeader::ETag));
        let (pol, mut buf) = (SecureAllowlistEncodePolicy::with_allowlist(SecureBodyConfig::new(), &policy_allow), [0u8; 128]);
        let mut ce = pol.chunked_encoder();
        assert_eq!(
            (
                SecureAllowlistEncodePolicy::finish_chunked_with_allowed_trailers(&mut ce, [(b"X-Only-Policy".as_slice(), b"1".as_slice())], &runtime_allow, &mut SliceSink::new(&mut buf)),
                SecureAllowlistEncodePolicy::finish_chunked_with_allowed_trailers(&mut ce, [(b"X-Only-Runtime".as_slice(), b"1".as_slice())], &runtime_allow, &mut SliceSink::new(&mut buf))
            ),
            (Err(EncodeError::ForbiddenTrailer), Err(EncodeError::ForbiddenTrailer))
        );
        let mut sink = SliceSink::new(&mut buf);
        let n = SecureAllowlistEncodePolicy::finish_chunked_with_allowed_trailers(&mut ce, [(b"X-Shared".as_slice(), b"ok".as_slice()), (b"ETag".as_slice(), b"\"v1\"".as_slice())], &runtime_allow, &mut sink).unwrap();
        assert_eq!(&sink.as_slice()[..n], b"0\r\nX-Shared: ok\r\nETag: \"v1\"\r\n\r\n");
        let (mut be, mut sink2) = (pol.body_encoder(Framing::Chunked), SliceSink::new(&mut buf));
        let n2 = SecureAllowlistEncodePolicy::finish_body_with_allowed_trailers(&mut be, [(b"X-Shared".as_slice(), b"2".as_slice())], &runtime_allow, &mut sink2).unwrap();
        assert_eq!(&sink2.as_slice()[..n2], b"0\r\nX-Shared: 2\r\n\r\n");
    }

    #[test]
    fn secure_body_decoder_interleaved_max_body_no_bypass_or_underflow() {
        use marbhttp_body_secure::{DrainStep, Framing, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, Step};
        let (chunk, mut dec) = (b"10\r\n0123456789abcdef\r\n", SecureBodyDecoder::new(Framing::Chunked, SecureBodyConfig::new().with_max_body(48)).unwrap());
        let wire = [chunk.repeat(4), b"0\r\n\r\n".to_vec()].concat();
        let Step::Data { consumed: c1, .. } = dec.step(&wire).unwrap() else { panic!() };
        let Step::Data { consumed: c2, .. } = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap() else { panic!() };
        let Step::Data { consumed: c3, .. } = dec.step(&wire[c1 + c2..]).unwrap() else { panic!() };
        assert_eq!((dec.total_decoded(), dec.step(&wire[c1 + c2 + c3..])), (48, Err(SecureBodyError::BodyTooLarge)));
        assert!(dec.is_errored() && dec.finish_eof() == Err(SecureBodyError::BodyTooLarge));
        dec.reset(Framing::Chunked).unwrap();
        assert_eq!(dec.drain(&wire, chunk.len()).unwrap(), DrainStep::LimitExceeded { consumed: chunk.len() });
        let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
        let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
        assert_eq!((dec.total_decoded(), dec.step(&wire[chunk.len() + a + b..])), (48, Err(SecureBodyError::BodyTooLarge)));
    }

    #[test]
    fn max_custom_allowlist_boundary_enforced() {
        use marbhttp_body_secure::{EncodeError, TrailerAllowlist, MAX_CUSTOM_ALLOWLIST};
        assert_eq!(MAX_CUSTOM_ALLOWLIST, 16);
        let names: Vec<Vec<u8>> = (0..=MAX_CUSTOM_ALLOWLIST).map(|i| format!("X-Max-{i:02}").into_bytes()).collect();
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        let ok = TrailerAllowlist::try_from_slice(&refs[..MAX_CUSTOM_ALLOWLIST]).unwrap();
        assert!(ok.contains(refs[0]) && ok.contains(refs[MAX_CUSTOM_ALLOWLIST - 1]) && !ok.contains(refs[MAX_CUSTOM_ALLOWLIST]));
        assert_eq!(TrailerAllowlist::try_from_slice(&refs), Err(EncodeError::ForbiddenTrailer));
    }

    #[test]
    fn secure_trailer_single_pass_underscore_and_malformed_precedence() {
        use marbhttp_body_secure::{validate_trailers, SecureBodyConfig, SecureBodyError};
        let cfg = SecureBodyConfig::new();
        // Framing header (including underscore-obfuscated) takes precedence over underscore and malformed.
        assert_eq!(validate_trailers(b"Content_Length: 1\r\n", &cfg), Err(SecureBodyError::TrailerFramingHeader));
        // Underscore takes precedence over malformed name when strict_no_underscores is enabled.
        assert_eq!(validate_trailers(b"X_Custom: 1\r\n", &cfg), Err(SecureBodyError::TrailerUnderscore));
        assert_eq!(validate_trailers(b"X_Bad Name: 1\r\n", &cfg), Err(SecureBodyError::TrailerUnderscore));
        assert_eq!(validate_trailers(b"Bad Name_X: 1\r\n", &cfg), Err(SecureBodyError::TrailerUnderscore));
        // Malformed name without underscore -> TrailerMalformedName.
        assert_eq!(validate_trailers(b"Bad Name: 1\r\n", &cfg), Err(SecureBodyError::TrailerMalformedName));
        // When strict_no_underscores = false, valid underscore passes while malformed underscore fails with TrailerMalformedName.
        let allow_us = cfg.with_strict_no_underscores(false);
        assert_eq!(validate_trailers(b"X_Custom: 1\r\n", &allow_us), Ok(()));
        assert_eq!(validate_trailers(b"X_Bad Name: 1\r\n", &allow_us), Err(SecureBodyError::TrailerMalformedName));
        assert_eq!(validate_trailers(b"Bad Name_X: 1\r\n", &allow_us), Err(SecureBodyError::TrailerMalformedName));
    }
}
