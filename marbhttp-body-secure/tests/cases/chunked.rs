#[cfg(feature = "std")]
use crate::common::io::assert_io_err;
use crate::common::*;
use marbhttp_body_secure::*;
use marbhttp_header_secure::{classify_known_header, is_forbidden_trailer_name, SecureMetadata as SM, SecureOutcome as SO, SecureResponseOutcome as SRO, Span};
#[cfg(feature = "std")]
use std::io::{BufRead, Cursor, ErrorKind, Read, Write};
use {EncodeError as EE, RequestMethod as M, SecureBodyConfig as C, SecureBodyError as E, SecureFraming as F};

const TOO_MANY_17: &[&[u8]] = &[b"X-A00", b"X-A01", b"X-A02", b"X-A03", b"X-A04", b"X-A05", b"X-A06", b"X-A07", b"X-A08", b"X-A09", b"X-A10", b"X-A11", b"X-A12", b"X-A13", b"X-A14", b"X-A15", b"X-A16"];
fn sbd(f: F, cfg: C) -> SecureBodyDecoder {
    SecureBodyDecoder::new(f, cfg).unwrap()
}

const ALL_FORBIDDEN_STR: &str = concat!(
    "TE Age Via Date Host Vary Range Cookie Expect Pragma Expires Trailer Upgrade Warning ",
    "If-Match If-Range Location Forwarded Connection Keep-Alive Set-Cookie Retry-After ",
    "Content-Type Max-Forwards Authorization Cache-Control Content-Range If-None-Match ",
    "Content-Length HTTP2-Settings Content-Encoding Content-Location Proxy-Connection ",
    "WWW-Authenticate If-Modified-Since Transfer-Encoding Proxy-Authenticate ",
    "Authentication-Info If-Unmodified-Since Proxy-Authorization Proxy-Authentication-Info"
);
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
    let ext_step = if cfg!(debug_assertions) { 64usize } else { 1 };
    eq!(
        dec.consumed => simd_wire.len();
        dec.trailers => simd_trl.as_slice();
        drive_ch(simd_wire, c, usize::MAX).unwrap().2.as_slice() => simd_trl.as_slice();
        ipr.body(&ip) => b"hello".as_slice();
        ipr.trailers(&ip) => simd_trl.as_slice();
        validate_trailers(simd_trl, &c) => Ok(());
        drive_ch(&ext_w, c8k, ext_step).unwrap().0 => b"hello".to_vec();
        drive_ip(&ext_w, c8k, ext_step).unwrap().0 => b"hello".to_vec();
        drive_ch(&trl_w, c8k, ext_step).unwrap().2 => trl_l.clone();
        drive_ip(&trl_w, c8k, ext_step).unwrap().2 => trl_l;
        validate_trailers(b"X_Bad;1: v\r\n", &c) => Err(E::TrailerUnderscore);
        validate_trailers(b"X_Bad;1: v\r\n", &len) => Err(E::TrailerMalformedName);
        drive_ch(lf, ns, 1).unwrap() => (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec());
        decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &len, |_| {}) => Ok(18);
        decode_secure_chunked_with(b"0\r\nX-V: ok\t\x80\xff\r\n\r\n", &c, |_| {}) => Ok(17)
    );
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
            validate_trailers(&raw, &strict) => Err(E::TrailerFramingHeader);
            SecureTrailerIter::new(&raw, strict).next().unwrap() => Err(E::TrailerFramingHeader);
            validate_trailers(&[lower.as_slice(), b": v\r\n"].concat(), &strict) => Err(E::TrailerFramingHeader);
            encode_chunk_end_with_trailers([(hdr, b"val".as_slice())], &mut sink) => Err(EE::ForbiddenTrailer);
            sink.len() => 0;
            encode_chunk_end_with_trailers_config([(obf.as_slice(), b"val".as_slice())], &lenient, Some(&[obf.as_slice()]), &mut sink) => Err(EE::ForbiddenTrailer);
            sink.len() => 0
        );
    }
    for obf in "A_u_t_h_o_r_i_z_a_t_i_o_n C_o_o_k_i_e R_a_n_g_e S_e_t_-_C_o_o_k_i_e T_r_a_i_l_e_r".split_whitespace().map(str::as_bytes) {
        assert_eq!(validate_trailers(&[obf, b": evil\r\n"].concat(), &lenient), Err(E::TrailerFramingHeader));
        assert_enc_err(128, EE::ForbiddenTrailer, |s| encode_chunk_end_with_trailers_config([(obf, b"evil".as_slice())], &lenient, None, s));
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
        be.write(b"ok", &mut sink) => Ok(7);
        be.finish_with_trailers([(b"X-Digest".as_slice(), b"a".as_slice()), (b"Server-Timing".as_slice(), b"b".as_slice())], &mut sink) => Err(EE::ForbiddenTrailer);
        be.finish_with_allowed_trailers([(b"X-Dyn".as_slice(), b"1".as_slice())], &[b"X-Dyn"], &mut sink) => Err(EE::ForbiddenTrailer);
        be.finish_with_allowed_trailers([(b"X-Digest".as_slice(), b"1".as_slice())], &[b"X-Digest"], &mut sink) => Ok(18);
        be.is_finished() => true;
        drive_ch(sink.as_slice(), strict, 5).unwrap().0 => b"ok".to_vec();
        svf.slices() => [b"2\r\n".as_slice(), b"hi", b"\r\n0\r\n\r\n"];
        svf.is_final() => true;
        senc.is_finished() => true;
        sbe.framing() => F::Chunked;
        sbe.frame_chunk(b"a").unwrap().slices() => [b"1\r\n".as_slice(), b"a", b"\r\n"];
        sbe.frame_final_chunk(b"b").unwrap().slices() => [b"1\r\n".as_slice(), b"b", b"\r\n0\r\n\r\n"];
        sbe.is_finished() => true;
        BodyEncoder::for_response(0, 200, M::Other, None).unwrap().framing() => F::CloseDelimited;
        BodyEncoder::for_request(0, None, true).map(|e| e.framing()) => Err(EE::InvalidFraming);
        BodyEncoder::for_request_with_config(1, Some(3), false, strict).unwrap().framing() => F::ContentLength(3)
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
        framing_from_secure_headers(cl33, 1, F::NoBody, &rc) => Err(E::BodyTooLarge);
        framing_from_secure_request_headers(cl33, 1, &rc) => Err(E::BodyTooLarge);
        framing_from_secure_response_headers(cl33, 1, 200, M::Other, &rc) => Err(E::BodyTooLarge);
        framing_from_secure_response_headers(cl33, 1, 200, M::Head, &rc) => Ok(F::NoBody);
        framing_from_secure_response_headers(cl33, 1, 304, M::Other, &rc) => Ok(F::NoBody)
    );
    for_cases!(
        |code, cl, ch, m, expected| {
            eq!(
                framing_from_secure_response(cl, ch, code, m) => expected;
                framing_from_secure_response_outcome(&mk_resp(code, cl, ch), m) => expected;
                SecureBodyDecoder::from_secure_response_outcome(&mk_resp(code, cl, ch), m, rc).map(|d| d.framing()) => expected
            );
        };
        100, None, false, M::Other, Ok(F::NoBody); 100, Some(5), false, M::Other, Err(E::FramingConflict); 100, None, true, M::Other, Err(E::FramingConflict); 100, Some(5), true, M::Other, Err(E::FramingConflict);
        204, None, false, M::Other, Ok(F::NoBody); 204, Some(5), false, M::Other, Err(E::FramingConflict); 204, None, true, M::Other, Err(E::FramingConflict); 204, Some(5), true, M::Other, Err(E::FramingConflict);
        304, Some(5), false, M::Other, Ok(F::NoBody); 304, None, true, M::Other, Err(E::FramingConflict); 304, Some(5), true, M::Other, Err(E::FramingConflict); 200, Some(9), false, M::Head, Ok(F::NoBody);
        200, Some(9), true, M::Head, Err(E::FramingConflict);
        200, Some(9), false, M::Connect, Err(E::FramingConflict);
        200, None, false, M::Connect, Ok(F::NoBody);
        200, Some(9), true, M::Connect, Err(E::FramingConflict);
        407, Some(15), false, M::Connect, Ok(F::ContentLength(15)); 200, None, true, M::Other, Ok(F::Chunked); 200, None, false, M::Other, Ok(F::CloseDelimited); 200, Some(5), true, M::Other, Err(E::FramingConflict);
    );
    let check5 = |hdrs: &[(&[u8], &[u8])], ver: u8, code: u16, method: M, cfg: C| {
        eq!(
            framing_from_secure_headers(hdrs.iter().copied(), ver, F::NoBody, &cfg).unwrap_err() => E::FramingConflict;
            framing_from_secure_request_headers(hdrs.iter().copied(), ver, &cfg).unwrap_err() => E::FramingConflict;
            framing_from_secure_response_headers(hdrs.iter().copied(), ver, code, method, &cfg).unwrap_err() => E::FramingConflict;
            SecureBodyDecoder::from_request_headers(hdrs.iter().copied(), ver, cfg).unwrap_err() => E::FramingConflict;
            SecureBodyDecoder::from_response_headers(hdrs.iter().copied(), ver, code, method, cfg).unwrap_err() => E::FramingConflict
        );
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
    eq!(
        req(&[(b"Host", b"a.com"), (b"Host", b"b.com")], 1, &strict) => Err(E::FramingConflict);
        req(&[(b"Host", b"a.com"), (b"X_Custom", b"1")], 1, &lenient) => Ok(F::NoBody);
        req(&[(b"Host", b"a.com"), (b"X-Very-Long-Header_Name", b"1")], 1, &strict) => Err(E::FramingConflict);
        req(&[(b"Host", b"a.com"), (b"X-Very-Long-Header_Name", b"1")], 1, &lenient) => Ok(F::NoBody);
        req(&[(b"X-No-Host", b"1")], 1, &strict) => Err(E::FramingConflict);
        req(&[(b"X-No-Host", b"1")], 0, &strict) => Ok(F::NoBody);
        req(&[(b"Host", b"bad host")], 1, &strict) => Err(E::FramingConflict);
        req(&[(b"Connection", b"keep-alive\x00")], 1, &strict) => Err(E::FramingConflict);
        resp(&[(b"Host", b"a.com"), (b"Host", b"b.com")], 200, M::Other, &strict) => Ok(F::CloseDelimited);
        resp(&[(b"Host", b"bad\x00val")], 200, M::Other, &strict) => Err(E::FramingConflict);
        req(&[(&[b'a'; 257], b"1")], 1, &strict) => Err(E::FramingConflict);
        req(&[(b"X-Big", &vec![b'v'; 65_537])], 1, &strict) => Err(E::FramingConflict);
        req(&[(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"abc")], 1, &strict) => Err(E::MalformedContentLength);
        req(&[(b"Transfer-Encoding", b"chunked"), (b"Content-Length", b"33")], 1, &rc) => Err(E::BodyTooLarge)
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
        framing_from_secure_outcome(&mk_req(Some(7), true)) => Err(E::FramingConflict);
        d.step(b"0\r\nX_Bad: 1\r\n\r\n") => Err(E::TrailerUnderscore);
        d.is_errored() => true;
        d.can_keep_alive() => false;
        d.reset(F::Chunked) => Ok(());
        d.is_errored() => false;
        d.drain(b"2\r\nhi\r\n0\r\nX-Ok: 1\r\n\r\nNEXT", 32) => Ok(DrainStep::Done { consumed: 21 });
        d.can_keep_alive() => true;
        d.reset(F::ContentLength(99)) => Err(E::BodyTooLarge);
        d.framing() => F::ContentLength(0);
        d.is_done() => false;
        d.is_errored() => true;
        d.can_keep_alive() => false;
        decode_secure_chunked_with_trailer_cb(sw, &c, |s| body.extend_from_slice(s), |t| trls.push(t)) => Ok(sw.len());
        body.as_slice() => b"test".as_slice();
        trls => vec![Trailer { name: b"!#$%&'*+-.^`|~", value: b"ok\x80\xff" }, Trailer { name: b"X-2", value: b"v" }];
        decode_secure_cl(b"hello!", 5, &rc) => Ok(b"hello".as_slice());
        cl.step(b"ab") => Ok(Step::Data { data: b"ab", consumed: 2 });
        cd.step(b"xyz") => Ok(Step::Data { data: b"xyz", consumed: 3 });
        cl.wire_read() => 2;
        cd.wire_read() => 3
    );
    for_cases!(
        |e: E| { assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}")); };
        E::Incomplete;
        E::BodyTooLarge;
        E::MalformedChunkSize;
        E::ChunkSizeOverflow;
        E::MalformedChunkExtension;
        E::MissingChunkTerminator;
        E::MalformedTrailer;
        E::TrailerFramingHeader;
        E::TrailerUnderscore;
        E::TrailerMalformedName;
        E::TrailerMalformedValue;
        E::FramingConflict;
        E::MalformedContentLength;
        E::OverheadTooLarge;
    );
    assert!(core::mem::size_of::<SecureChunkedDecoder>() <= 104 && core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104 && core::mem::size_of::<SecureBodyDecoder>() < 144);
}

#[test]
fn followup_security_hardening_and_edges() {
    let (strict, lenient, mut scratch) = (C::new(), C::new().with_strict_no_underscores(false), [0u8; 512]);
    for name in "Content__Length C_o_n_t_e_n_t_L_e_n_g_t_h __________________Content_Length T_r_a_n_s_f_e_r_-_E_n_c_o_d_i_n_g H_o_s_t".split_whitespace().map(str::as_bytes) {
        let wire = [b"0\r\n".as_slice(), name, b": 5\r\n\r\n"].concat();
        eq!(
            framing_from_secure_headers([(name, b"5".as_slice())], 1, F::NoBody, &lenient) => Err(E::FramingConflict);
            framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (name, b"5")], 1, &lenient) => Err(E::FramingConflict);
            decode_secure_chunked_with(&wire, &lenient, |_| {}) => Err(E::TrailerFramingHeader);
            validate_trailers(&wire[3..wire.len() - 2], &lenient) => Err(E::TrailerFramingHeader)
        );
        assert_enc_err(512, EE::ForbiddenTrailer, |s| encode_chunk_end_with_trailers_config([(name, b"5".as_slice())], &lenient, None, s));
    }
    for bad_conn in "content_length transfer_encoding h_o_s_t __________________Content_Length".split_whitespace().map(str::as_bytes) {
        for cfg in [&strict, &lenient] {
            eq!(
                framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", bad_conn)], 1, cfg) => Err(E::FramingConflict);
                framing_from_secure_response_headers([(b"Connection".as_slice(), bad_conn)], 1, 200, M::Other, cfg) => Err(E::FramingConflict)
            );
        }
    }
    for obf in "R_e_t_r_y_A_f_t_e_r __________________Location C_o_n_t_e_n_t_L_o_c_a_t_i_o_n".split_whitespace().map(str::as_bytes) {
        assert_eq!(decode_secure_chunked_with(&[b"0\r\n".as_slice(), obf, b": 1\r\n\r\n"].concat(), &lenient, |_| {}), Err(E::TrailerFramingHeader));
        assert_enc_err(512, EE::ForbiddenTrailer, |s| encode_chunk_end_with_trailers_config([(obf, b"1".as_slice())], &lenient, None, s));
    }
    let empty_pairs: [(&[u8], &[u8]); 0] = [];
    assert_eq!(framing_from_secure_response_headers(empty_pairs, 1, 200, M::Connect, &strict), Ok(F::NoBody));
    for bad in [&[(b"Content-Length".as_slice(), b"0".as_slice())][..], &[(b"Transfer-Encoding", b"chunked")]] {
        eq!(
            framing_from_secure_response_headers(bad.iter().copied(), 1, 200, M::Connect, &strict) => Err(E::FramingConflict);
            framing_from_secure_response_headers(bad.iter().copied(), 1, 201, M::Connect, &strict) => Err(E::FramingConflict)
        );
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
        encode_chunk_end_with_trailers([(b"X-Ok".as_slice(), v280.as_slice()), (b"Age", b"1")], &mut sbuf) => Err(EE::ForbiddenTrailer);
        sbuf.as_slice() => b"PRE".as_slice();
        encode_chunk_end_with_trailers([(b"X-Ok".as_slice(), v280.as_slice())], &mut ss) => Err(EE::SinkOverflow);
        ss.as_slice() => b"P:".as_slice();
        decode_secure_chunked_with(&w33_ok, &strict, |_| {}) => Ok(w33_ok.len());
        decode_secure_chunked_with(&w33, &strict, |_| {}) => Err(E::TrailerFramingHeader);
        decode_secure_chunked_in_place(&mut w33.clone(), &strict) => Err(E::TrailerFramingHeader);
        decode_secure_chunked_with(b"0\r\n\r\n", &z, |_| {}) => Ok(5);
        decode_secure_chunked_with(b"1\r\na\r\n0\r\n\r\n", &z, |_| {}) => Err(E::BodyTooLarge);
        decode_secure_chunked_with(b"0\r\nX-A: 1\r\n\r\n", &z, |_| {}) => Err(E::MalformedTrailer)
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
            do_step!(b"5\r\nhello") => Ok(Step::Data { data: b"hello", consumed: 8 });
            do_step!(b"\r\n5\r\nworld") => Ok(Step::Data { data: b"world", consumed: 10 });
            do_step!(b"\r\n0\r\n\r\nNEXT") => Ok(Step::End { trailers: &[], consumed: 7 });
            if use_bd { (bd.is_done(), bd.total_decoded(), bd.wire_read()) } else { (cd.is_done(), cd.total_decoded(), cd.wire_read()) } => (true, 10, 25)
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
    let expected_cd = b"sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:";
    let (d101, d_conn, wire) = (
        SecureBodyDecoder::from_response_headers(empty_hdrs, 1, 101, M::Other, strict).unwrap(),
        SecureBodyDecoder::from_response_headers(empty_hdrs, 1, 200, M::Connect, strict).unwrap(),
        b"3\r\nabc\r\n0\r\nContent-Digest: sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:\r\n\r\n",
    );
    let (body, pos, trls) = drive_trl(&mut SecureBodyDecoder::new(F::Chunked, strict).unwrap(), wire, 4, |d, b, cb| d.step_with_trailers(b, cb));
    let parsed_cd = marbhttp_header_secure::digest::ContentDigest::parse(&trls[0].1).unwrap();
    let mut dv = marbhttp_body_secure::DigestVerifier::from_content_digest(&parsed_cd).unwrap();
    dv.update(&body);
    assert_eq!(dv.verify(), Ok(()));
    eq!(
        framing_from_secure_headers([(b"C_o_o_k_i_e".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient) => Ok(F::NoBody);
        framing_from_secure_headers([(b"___".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient) => Ok(F::NoBody);
        validate_trailers(b"___: 1\r\n", &lenient) => Ok(());
        validate_trailers(b"X_Very_Long_Custom_Trailer_Name_Exceeding_24_Chars: 1\r\n", &lenient) => Ok(());
        d101.framing() => F::NoBody;
        d101.can_keep_alive() => false;
        d_conn.framing() => F::NoBody;
        d_conn.can_keep_alive() => false;
        pos => wire.len();
        body.as_slice() => b"abc".as_slice();
        trls => vec![(b"Content-Digest".to_vec(), expected_cd.to_vec())]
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
        framing_from_secure_headers(&custom_req, 1, F::NoBody, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_headers(pair_req, 1, F::NoBody, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_request_headers(&custom_req, 1, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_request_headers(pair_req, 1, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_response_headers(&custom_req, 1, 200, M::Other, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_response_headers(pair_req, 1, 200, M::Other, &cfg) => Ok(F::ContentLength(9));
        framing_from_secure_response_headers(&custom_req, 1, 200, M::Head, &cfg) => Ok(F::NoBody)
    );
    let (mut raw, empty_trl) = ([0u8; 64], [(&b""[..], &b""[..]); 0]);
    let mut sink = SliceSink::new(&mut raw);
    for framing in [F::NoBody, F::ContentLength(0), F::CloseDelimited] {
        let mut be = SecureBodyEncoder::new(framing);
        eq!(
            be.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], &mut sink) => Err(EE::InvalidFraming);
            be.finish_with_allowed_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], &[b"X-Digest"], &mut sink) => Err(EE::InvalidFraming);
            be.is_finished() => false;
            be.finish_with_trailers(empty_trl, &mut sink) => Ok(0);
            be.is_finished() => true
        );
    }
}

#[test]
fn configurable_max_trailer_name_and_exact_max_trailer_line_crlf() {
    assert_eq!(C::new().max_trailer_name, 256);
    let (small_name, ok8, bad9) = (C::new().with_max_trailer_name(8), b"0\r\nX-Name08: 012345678901234567890123\r\n\r\n", b"0\r\nX-Name009: 012345678901234567890123\r\n\r\n");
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
        decode_secure_chunked_with(ok8, &small_name, |_| {}) => Ok(ok8.len());
        validate_trailers(&ok8[3..ok8.len() - 2], &small_name) => Ok(());
        drive_ch(ok8, small_name, 5).unwrap().1 => ok8.len();
        drive_ip(ok8, small_name, 5).unwrap().1 => ok8.len();
        validate_trailers(&bad9[3..bad9.len() - 2], &small_name) => Err(E::TrailerMalformedName);
        SecureTrailerIter::new(&bad9[3..bad9.len() - 2], small_name).next() => Some(Err(E::TrailerMalformedName));
        with_sink::<512, _>(|s| encode_chunk_end_with_trailers_config([(b"X-Name08".as_slice(), b"v".as_slice())], &small_name, None, s)).0 => Ok(18);
        framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Name08", b"1")], 1, &small_name) => Ok(F::NoBody);
        framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Name009", b"1")], 1, &small_name) => Err(E::FramingConflict);
        decode_secure_chunked_with(&w300, &big_name, |_| {}) => Ok(w300.len());
        validate_trailers(&w300[3..w300.len() - 2], &big_name) => Ok(());
        drive_ch(&w300, big_name, 17).unwrap().1 => w300.len();
        with_sink::<512, _>(|s| encode_chunk_end_with_trailers_config([(n300.as_slice(), b"v".as_slice())], &big_name, None, s)).0 => Ok(310);
        decode_secure_chunked_with(line35_wire, &C::new().with_max_trailer_line(33), |_| {}) => Ok(line35_wire.len());
        decode_secure_chunked_with_trailer_cb(line35_wire, &C::new().with_max_trailer_line(33), |_| {}, |_| seen_cb += 1) => Ok(line35_wire.len());
        seen_cb => 1;
        validate_trailers(b"X-A: 1234\n", &lf9) => Ok(());
        validate_trailers(b"X-A: 1234\r\n", &lf9) => Ok(());
        validate_trailers(b"X-A: 12345\n", &lf9) => Err(E::MalformedTrailer);
        validate_trailers(b"X-A: 12345\r\n", &lf9) => Err(E::MalformedTrailer)
    );
    assert_enc_err(512, EE::InvalidTrailerName, |s| encode_chunk_end_with_trailers_config([(b"X-Name009".as_slice(), b"v".as_slice())], &small_name, None, s));
    assert_enc_err(512, EE::InvalidTrailerName, |s| ChunkedEncoder::with_config(small_name).finish_with_trailers([(b"X-Name009".as_slice(), b"v".as_slice())], s));
    assert_enc_err(512, EE::InvalidTrailerName, |s| encode_chunk_end_with_trailers_config([(n301.as_slice(), b"v".as_slice())], &big_name, None, s));
    assert_enc_err(512, EE::InvalidTrailerName, |s| encode_chunk_end_with_trailers_config([(b"X".as_slice(), b"v".as_slice())], &zero_name, None, s));
    let (res8, out8) = with_sink::<512, _>(|s| encode_chunk_end_with_trailers_config([(b"X-A".as_slice(), b"123".as_slice())], &lim8, None, s));
    eq!(
        res8 => Ok(15);
        out8.as_slice() => b"0\r\nX-A: 123\r\n\r\n".as_slice();
        decode_secure_chunked_with(&out8, &lim8, |_| {}) => Ok(15);
        validate_trailers(b"X-A: 123\r\n", &lim8) => Ok(());
        drive_ch(&out8, lim8, 1).unwrap().2.as_slice() => b"X-A: 123\r\n".as_slice();
        drive_ip(&out8, lim8, 1).unwrap().2.as_slice() => b"X-A: 123\r\n".as_slice()
    );
    for tight in [lim7, lim6] {
        all_err(b"0\r\nX-A: 123\r\n\r\n", tight, E::MalformedTrailer);
        assert_enc_err(512, EE::ForbiddenTrailer, |s| encode_chunk_end_with_trailers_config([(b"X-A".as_slice(), b"123".as_slice())], &tight, None, s));
        assert_enc_err(512, EE::ForbiddenTrailer, |s| BodyEncoder::with_config(F::Chunked, tight).finish_with_trailers([(b"X-A".as_slice(), b"123".as_slice())], s));
        assert_eq!(validate_trailers(b"X-A: 123\r\n", &tight), Err(E::MalformedTrailer));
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
        serr => E::OverheadTooLarge;
        sdec.step_with_trailers(b"0\r\n\r\n", |_| panic!("latched error must not invoke callback")) => Err(E::OverheadTooLarge);
        decode_secure_chunked_with(ok8, &cfg8, |_| {}) => Ok(ok8.len());
        drive_ch(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice();
        drive_ip(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice();
        SecureTrailerIter::new(b"X-Ok: 1\r\nX-Ctl: \x01\r\n", cfg).collect::<Result<Vec<_>, _>>() => Err(E::TrailerMalformedValue)
    );
    all_err(b"5    ;1234\r\nhello\r\n0\r\n\r\n", cfg8, E::MalformedChunkExtension);
    all_err(b"5    ;a\r\nhello\r\n0\r\n\r\n", C::new().with_max_extension(4), E::MalformedChunkExtension);
    all_err(b"1;\r\nX\r\n0\r\n\r\n", C::new().with_max_extension(0), E::MalformedChunkExtension);
    all_err(b"1;a\r\nX\r\n0\r\n\r\n", C::new().with_max_extension(1), E::MalformedChunkExtension);
    for_cases!(
        |raw: &[u8], exp| { assert_eq!(validate_trailers(raw, &cfg), exp); };
        b"", Ok(()); b"X-Very-Long-Trailer-Name-2026: ok\r\nX-Bang!Dot.Star*: ok\r\n", Ok(()); b"X-Short: ok\r\nX-Tail-Ctl: a\x07b\r\n", Err(E::TrailerMalformedValue);
        b"X-Pad-To-Force-32-Byte-Simd: 0123456789abcdef\r\nX-Bad: a\x7fb\r\n", Err(E::TrailerMalformedValue);
        b"X-Ok: 1\r\nContent-Length: 5\r\n", Err(E::TrailerFramingHeader);
        b"X-Ok: 1\r\nX_Under: 2\r\n", Err(E::TrailerUnderscore);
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
    let allow_forb = TrailerAllowlist::try_from_slice(&[b"Content-Length".as_slice(), b"ETag"]).unwrap();
    let (forb_pair, blocked_pair, over_budget_pairs) = (
        [(b"Content-Length".as_slice(), b"5".as_slice())],
        [(b"X-Blocked".as_slice(), b"1".as_slice())],
        [(b"ETag".as_slice(), b"12".as_slice()), (b"X-Sig".as_slice(), b"ab".as_slice()), (b"X-Digest".as_slice(), b"xyz".as_slice())],
    );
    eq!(
        def.max_total_ext_bytes => 16 * 1024;
        def.max_total_trailer_bytes => 16 * 1024;
        decode_secure_chunked_with(ext_ok, &cfg_ext, |_| {}) => Ok(ext_ok.len());
        decode_secure_chunked_with(trl_ok, &cfg_trl, |_| {}) => Ok(trl_ok.len());
        validate_trailers(&trl_ok[3..trl_ok.len() - 2], &cfg_trl) => Ok(());
        validate_trailers(&trl_bad[3..trl_bad.len() - 2], &cfg_trl) => Err(E::MalformedTrailer);
        SecureTrailerIter::new(&trl_bad[3..trl_bad.len() - 2], cfg_trl).collect::<Result<Vec<_>, _>>() => Err(E::MalformedTrailer);
        TrailerAllowlist::try_from_slice(&too_many) => Err(EE::ForbiddenTrailer)
    );
    assert_enc_err(128, EE::ForbiddenTrailer, |s| ChunkedEncoder::with_config(def).finish_with_allowed_trailers([(b"Content-Length".as_slice(), b"5".as_slice())], &[b"Content-Length"], s));
    assert_enc_err(128, EE::ForbiddenTrailer, |s| ChunkedEncoder::with_config(def).with_compiled_allowlist(allow_forb).resumable_trailers(&forb_pair).unwrap().step(s));
    assert_enc_err(128, EE::ForbiddenTrailer, |s| BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow).resumable_trailers(&blocked_pair).unwrap().step(s));
    assert_enc_err(128, EE::ForbiddenTrailer, |s| BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow).resumable_trailers(&over_budget_pairs).unwrap().step(s));
    let ok_pairs = [(b"ETag".as_slice(), b"12".as_slice()), (b"X-Sig".as_slice(), b"ab".as_slice())];
    for sink_cap in [1usize, 4, 16] {
        let mut senc = BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow);
        let mut wire = enc_with(32, |s| senc.write(b"hi", s));
        let mut rt = senc.resumable_trailers(&ok_pairs).unwrap();
        while !rt.is_finished() {
            let chunk = enc_with(sink_cap, |s| rt.step(s).inspect(|&n| assert!(n > 0)));
            wire.extend_from_slice(&chunk);
        }
        let mut got = Vec::new();
        eq!(
            senc.is_finished() => true;
            senc.size_hint().exact() => Some(0);
            wire.as_slice() => b"2\r\nhi\r\n0\r\nETag: 12\r\nX-Sig: ab\r\n\r\n".as_slice();
            decode_secure_chunked_with_trailer_cb(&wire, &cfg_trl, |_| {}, |t| got.push((t.name.to_vec(), t.value.to_vec()))) => Ok(wire.len());
            got => vec![(b"ETag".to_vec(), b"12".to_vec()), (b"X-Sig".to_vec(), b"ab".to_vec())]
        );
    }
    let s1 = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", b"close")], 1, def).unwrap();
    eq!(
        s1.can_keep_alive() => false;
        s1.size_hint().exact() => Some(0);
        SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", b"keep-alive")], 0, def).unwrap().can_keep_alive() => true;
        SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice())], 0, def).unwrap().can_keep_alive() => false;
        SecureBodyDecoder::from_response_headers([(b"Connection".as_slice(), b"close".as_slice())], 1, 204, M::Other, def).unwrap().can_keep_alive() => false;
        SecureBodyDecoder::from_response_headers([(b"Connection".as_slice(), b"keep-alive".as_slice())], 0, 204, M::Other, def).unwrap().can_keep_alive() => true
    );
}

#[test]
fn secure_parity_allowlist_overflow_inplace_and_expect100() {
    let (def, lenient) = (C::new(), C::new().with_strict_no_underscores(false));
    for bad in [b"T_E".as_slice(), b"Keep_Alive", b"Proxy_Connection"] {
        eq!(framing_from_secure_request_headers([(bad, b"1".as_slice())], 1, &lenient) => Err(E::FramingConflict); validate_trailers(&[bad, b": 1\r\n"].concat(), &lenient) => Err(E::TrailerFramingHeader));
    }
    const WITH_ETAG: &[&[u8]] = &[b"ETag", b"X-A00", b"X-A01", b"X-A02", b"X-A03", b"X-A04", b"X-A05", b"X-A06", b"X-A07", b"X-A08", b"X-A09", b"X-A10", b"X-A11", b"X-A12", b"X-A13", b"X-A14", b"X-A15", b"X-A16"];
    let ov = TrailerAllowlist::from_slice(WITH_ETAG);
    let pairs = [(b"ETag".as_slice(), b"ok".as_slice()), (b"X-Forbidden".as_slice(), b"no".as_slice())];
    let mut rt = ChunkedEncoder::with_config(def).with_compiled_allowlist(TrailerAllowlist::try_from_slice(&[b"ETag".as_slice()]).unwrap()).resumable_trailers(&pairs).unwrap();
    assert!(ov.is_overflowed() && !ov.contains(b"ETag") && !ov.contains(b"X-A00"));
    eq!(
        SecureEncodePolicy::new(def).try_with_trailer_allowlist(TOO_MANY_17) => Err(EE::ForbiddenTrailer);
        ChunkedEncoder::with_config(def).try_with_trailer_allowlist(TOO_MANY_17).map(|_| ()) => Err(EE::ForbiddenTrailer);
        BodyEncoder::with_config(F::Chunked, def).try_with_trailer_allowlist(TOO_MANY_17).map(|_| ()) => Err(EE::ForbiddenTrailer)
    );
    assert_enc_err(64, EE::ForbiddenTrailer, |s| ChunkedEncoder::with_config(def).with_trailer_allowlist(WITH_ETAG).finish_with_trailers([(b"ETag".as_slice(), b"1".as_slice())], s));
    assert_enc_err(64, EE::ForbiddenTrailer, |s| rt.step(s));
    assert_eq!(rt.wire_written(), 0);
    let (trl_wire, ip_wire) = (b"0\r\nX-A: 1234567890\r\nX-B: 1234567890\r\n\r\n", b"5\r\nhello\r\n0\r\nETag: 1111111111\r\nX-Two: 2222222222\r\n\r\n");
    for win in [1usize, 4, 9, usize::MAX] {
        eq!(drive_ch(trl_wire, C::new().with_max_trailer_line(14), win) => Err(E::MalformedTrailer); drive_ch(trl_wire, C::new().with_max_total_trailer_bytes(30), win) => Err(E::MalformedTrailer));
    }
    eq!(
        drive_ip_trl(ip_wire, def, 20) => (b"hello".to_vec(), ip_wire.len(), vec![(b"ETag".to_vec(), b"1111111111".to_vec()), (b"X-Two".to_vec(), b"2222222222".to_vec())]);
        SecureInPlaceChunkedDecoder::new(def).step_with_trailers(&mut b"0\r\nContent-Length: 1\r\n\r\n".to_vec(), |_| {}) => Err(E::TrailerFramingHeader)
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
    eq!(
        validate_trailers_with_allowlist(ok_trl, &cfg, &parsed) => Ok(());
        acfg.validate_trailers(ok_trl) => Ok(());
        acfg.decode_chunked_with(ok_wire, |_| {}) => Ok(ok_wire.len());
        acfg.decode_chunked_with_trailers(ok_wire, |_| {}).unwrap().trailers => ok_trl.as_slice();
        acfg.decode_chunked_with_trailer_cb(ok_wire, |_| {}, |t| cb_trls.push((t.name.to_vec(), t.value.to_vec()))) => Ok(ok_wire.len());
        cb_trls => vec![(b"X-Digest".to_vec(), b"sha256=ok".to_vec()), (b"X-Forwarded-Proto".to_vec(), b"https".to_vec()), (b"ETag".to_vec(), b"\"v1\"".to_vec())];
        ip_res.body(&ip_ok) => b"hello".as_slice();
        ip_res.trailers(&ip_ok) => ok_trl.as_slice();
        acfg.trailer_iter(ok_trl).collect::<Result<Vec<_>, _>>().unwrap().len() => 3;
        acfg.trailer_iter(ok_trl).fold(0usize, |acc, r| acc + usize::from(r.is_ok())) => 3
    );
    let (undeclared_wire, undeclared_trl) = (b"5\r\nhello\r\n0\r\nX-Digest: sha256=ok\r\nX-Unexpected: 1\r\n\r\n", b"X-Digest: sha256=ok\r\nX-Unexpected: 1\r\n");
    for win in [1usize, 7, usize::MAX] {
        eq!(
            drive_ch(ok_wire, acfg, win).unwrap() => (b"hello".to_vec(), ok_wire.len(), ok_trl.to_vec());
            drive_ip(ok_wire, acfg, win).unwrap() => (b"hello".to_vec(), ok_wire.len(), ok_trl.to_vec());
            drive_ch(undeclared_wire, acfg, win) => Err(E::TrailerNotAllowed);
            drive_ip(undeclared_wire, acfg, win) => Err(E::TrailerNotAllowed)
        );
    }
    let (mut cd_bad, mut bd_bad, mut ip_bad) = (acfg.chunked_decoder(), acfg.body_decoder(Framing::Chunked).unwrap(), acfg.in_place_chunked_decoder());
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
        ip_bad.step(&mut undeclared_wire.to_vec()) => Err(E::TrailerNotAllowed)
    );
    let allow_forb = TrailerAllowlist::try_from_slice(&[b"Content-Length".as_slice(), b"X_Custom"]).unwrap();
    let (fcfg, lcfg, ocfg, ncfg) = (cfg.with_trailer_allowlist(&allow_forb), lenient.with_trailer_allowlist(&allow_forb), cfg.with_trailer_allowlist(&a16), cfg.with_optional_trailer_allowlist(None));
    eq!(
        fcfg.validate_trailers(b"Content-Length: 5\r\n") => Err(E::TrailerFramingHeader);
        fcfg.validate_trailers(b"X_Custom: 1\r\n") => Err(E::TrailerUnderscore);
        lcfg.validate_trailers(b"X_Custom: 1\r\n") => Ok(());
        lcfg.validate_trailers(b"X_Other: 1\r\n") => Err(E::TrailerNotAllowed);
        acfg.validate_trailers(b"X-Unexpected: a\x01b\r\n") => Err(E::TrailerMalformedValue);
        ocfg.validate_trailers(b"ETag: \"v1\"\r\n") => Err(E::TrailerNotAllowed);
        ncfg.validate_trailers(undeclared_trl) => Ok(());
        ncfg.decode_chunked_with(undeclared_wire, |_| {}) => Ok(undeclared_wire.len())
    );
}

#[test]
fn secure_expect_417_and_keep_alive_reset_latching() {
    let cfg = C::new();
    let bad = [(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"4".as_slice()), (b"Expect".as_slice(), b"unknown-token".as_slice())];
    assert_eq!((framing_from_secure_request_headers(bad, 1, &cfg), SecureBodyDecoder::from_request_headers(bad, 1, cfg).unwrap_err()), (Err(E::ExpectationFailed), E::ExpectationFailed));
    let mut dec =
        SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length".as_slice(), b"3".as_slice()), (b"Expect".as_slice(), b"100-continue".as_slice())], 1, cfg).unwrap();
    assert!(dec.expects_100_continue() && dec.step(b"abc") == Ok(Step::Data { data: b"abc", consumed: 3 }) && dec.is_done());
    assert_eq!((dec.reset_from_request_headers(bad, 1), dec.is_errored(), dec.step(b"x")), (Err(E::ExpectationFailed), true, Err(E::ExpectationFailed)));
}

#[cfg(feature = "std")]
#[test]
fn secure_body_writer_and_reader_roundtrip_and_forbidden_trailer_guard() {
    let mut w_bad = SecureBodyEncoder::new(F::Chunked).into_writer(Vec::new());
    w_bad.write_all(b"hello").unwrap();
    assert_io_err(&w_bad.finish_with_trailers([(b"Host".as_slice(), b"evil.com".as_slice())]).unwrap_err(), ErrorKind::InvalidInput, &EE::ForbiddenTrailer);
    let mut w_ok = SecureBodyEncoder::new(F::Chunked).into_writer(Vec::new());
    w_ok.write_all(b"secure ").unwrap();
    w_ok.write_all(b"stream").unwrap();
    let wire = w_ok.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256=abc".as_slice())]).unwrap();
    let mut reader = SecureBodyReader::<_, 32>::new(Cursor::new(wire), sbd(F::Chunked, C::new()));
    let mut decoded = Vec::new();
    reader.read_to_end(&mut decoded).unwrap();
    assert!(decoded == b"secure stream" && reader.decoder().is_done());
}

#[test]
fn secure_truncated_malformed_trailers_and_htab_simd() {
    let cfg = C::new();
    for bad in [&b"0\r\nfoo\r"[..], b"0\r\n:bar\r"] {
        assert_eq!((decode_secure_chunked_with(bad, &cfg, |_| {}), SecureChunkedDecoder::new(cfg).step(bad)), (Err(E::MalformedTrailer), Err(E::MalformedTrailer)));
    }
    let good = format!("X-Good: a\t{}\tb\r\n", "v".repeat(128));
    assert_eq!(validate_trailers(good.as_bytes(), &cfg), Ok(()));
    let collected: Vec<_> = SecureTrailerIter::new(good.as_bytes(), cfg).map(|r| r.unwrap()).collect();
    assert!(collected.len() == 1 && collected[0].name == b"X-Good");
    assert_eq!(validate_trailers(format!("X-Bad: a\t{}\x07b\r\n", "v".repeat(64)).as_bytes(), &cfg), Err(E::TrailerMalformedValue));
}

#[test]
fn secure_body_decoder_cl_drain_and_collect_bounded() {
    let cfg = C::new().with_max_body(32);
    let mut d = sbd(F::ContentLength(6), cfg);
    assert_eq!((d.drain(b"abcdef", 4), d.drain(b"ef", 4), d.is_done()), (Ok(DrainStep::LimitExceeded { consumed: 4 }), Ok(DrainStep::Done { consumed: 2 }), true));
    #[cfg(feature = "alloc")]
    {
        let (col, n) = collect_secure_body_bounded(F::Chunked, b"3\r\nabc\r\n0\r\nX-Check: 1\r\n\r\n", cfg).unwrap();
        assert_eq!((col.body.as_slice(), n, col.trailers.len()), (b"abc".as_slice(), 25, 1));
        assert_eq!(collect_secure_body_bounded(F::Chunked, b"0\r\nHost: evil\r\n\r\n", cfg), Err(E::TrailerFramingHeader));
    }
}

#[cfg(feature = "std")]
#[test]
fn secure_body_reader_bufread_and_into_parts() {
    let mut r = SecureBodyReader::<_, 4096>::new(Cursor::new(&b"4\r\nfoo\n\r\n0\r\n\r\nNEXT"[..]), sbd(F::Chunked, C::new()));
    let mut line = String::new();
    assert_eq!((r.read_line(&mut line).unwrap(), line.as_str()), (4, "foo\n"));
    assert_eq!((r.read_line(&mut line).unwrap(), r.remaining_wire()), (0, b"NEXT".as_slice()));
    let (_, dec, rem, trls) = r.into_parts();
    assert!(dec.is_done() && rem == b"NEXT" && trls.is_empty());
}

#[test]
fn secure_slow_trailer_validation_precedence() {
    let tcfg = C::new().with_max_trailer_line(32);
    for (raw, exp) in
        [(b"Host: a\x01\r\n".as_slice(), E::TrailerFramingHeader), (b"X_Bad: a\x01\r\n", E::TrailerUnderscore), (b"X Bad: a\x01\r\n", E::TrailerMalformedName), (b"X-Ok: a\x01\r\n", E::TrailerMalformedValue)]
    {
        assert_eq!(validate_trailers(raw, &tcfg), Err(exp));
    }
    for (raw, exp) in [(b"0\r\nX-Ok: a\x01".as_slice(), E::Incomplete), (b"0\r\nX-Ok: a\x01\r", E::Incomplete), (b"0\r\nX-Ok: a\x01\rx", E::MalformedTrailer)] {
        assert_eq!(decode_secure_chunked_with(raw, &tcfg, |_| {}), Err(exp));
    }
}

#[test]
fn secure_chunked_long_hex_varied_and_overhead_limits() {
    let (big, cfg, mut eager) = (vec![b'z'; 0x10003], C::new().with_max_body(1 << 20), Vec::new());
    let wire = [b"10003;e=1\r\n".as_slice(), &big, b"\r\n0000000000000004\r\ntest\r\n0\r\n\r\n"].concat();
    assert_eq!((cfg.with_optional_trailer_allowlist(None).decode_chunked_with(&wire, |d| eager.extend_from_slice(d)).unwrap(), eager.len()), (wire.len(), big.len() + 4));
    for step_sz in [7, 1024, wire.len()] {
        let (mut dec, mut bdec) = (SecureChunkedDecoder::new(cfg), sbd(F::Chunked, cfg));
        assert_eq!(check_split(&mut dec, &wire, step_sz, SecureChunkedDecoder::step, SecureChunkedDecoder::wire_read, SecureChunkedDecoder::is_done), eager);
        assert_eq!(check_split(&mut bdec, &wire, step_sz, SecureBodyDecoder::step, SecureBodyDecoder::wire_read, SecureBodyDecoder::is_done), eager);
    }
    let ovh_cfg = C::new().with_max_extension(2048).with_max_total_ext_bytes(200_000).with_max_body(1 << 20);
    let ovh_wire = [format!("1;a={}\r\nx\r\n", "b".repeat(1000)).repeat(120).into_bytes(), b"0\r\n\r\n".to_vec()].concat();
    assert_eq!(drive_ch(&ovh_wire, ovh_cfg, ovh_wire.len()), Err(E::OverheadTooLarge));
}

#[test]
fn secure_short_trailers_validation() {
    let (cfg, short_trls) = (C::new(), b"a: 1\r\nx-b: 2\r\nx-16-byte-hdr: val\r\n");
    assert_eq!(
        (validate_trailers(short_trls, &cfg), SecureTrailerIter::new(short_trls, cfg).collect::<Result<Vec<_>, _>>().unwrap().len(), validate_trailers(b"a: 1\x7f\r\n", &cfg)),
        (Ok(()), 3, Err(E::TrailerMalformedValue))
    );
}

#[test]
fn secure_avx2_trailer_straddle_boundaries_16_to_68_bytes() {
    let cfg = C::new();
    assert_avx2_trailer_straddle(
        cfg,
        &[0x00, 0x01, 0x07, 0x1F, 0x7F],
        E::TrailerMalformedValue,
        &[(b"Content-Length: 10", E::TrailerFramingHeader), (b"X-Second: bad\x7fval", E::TrailerMalformedValue)],
        |b| assert_eq!(validate_trailers(b, &cfg), Ok(())),
        |b, e| assert_eq!(validate_trailers(b, &cfg), Err(e)),
    );
}

#[test]
fn forbidden_known_mask_matches_is_forbidden_trailer_name_for_all_known_headers() {
    let cfg = C::new();
    for h in KnownHeader::ALL {
        let (name, block) = (h.as_bytes(), [h.as_bytes(), b": 1\r\n"].concat());
        let (wire, allow) = ([b"0\r\n".as_slice(), &block, b"\r\n"].concat(), TrailerAllowlist::empty().with_known(h));
        let acfg = cfg.with_trailer_allowlist(&allow);
        assert_eq!(h.is_forbidden_trailer(), is_forbidden_trailer_name(name), "is_forbidden_trailer parity for {h:?}");
        let got = (validate_trailers(&block, &cfg), TrailerAllowlist::from_trailer_header(name), marbhttp_body::ChunkedDecoder::new(acfg).step(&wire));
        if is_forbidden_trailer_name(name) {
            assert_eq!(got, (Err(E::TrailerFramingHeader), Err(E::TrailerFramingHeader), Err(E::TrailerFramingHeader)), "forbidden {h:?}");
        } else {
            assert_eq!(got, (Ok(()), Ok(allow), Ok(Step::End { trailers: &block, consumed: wire.len() })), "allowed {h:?}");
        }
    }
    for name in [b"keep-alive".as_slice(), b"proxy-connection", b"warning", b"authentication-info", b"proxy-authentication-info"] {
        assert!(is_forbidden_trailer_name(name));
        assert_eq!((validate_trailers(&[name, b": 1\r\n"].concat(), &cfg), TrailerAllowlist::from_trailer_header(name)), (Err(E::TrailerFramingHeader), Err(E::TrailerFramingHeader)));
    }
}

#[test]
fn secure_body_types_implement_hash_eq_clone_debug() {
    let allow = TrailerAllowlist::from_slice(&[b"x-digest"]);
    let (pol_none, pol_empty) = (SecureEncodePolicy::new(C::new()), SecureEncodePolicy::new(C::new()).with_compiled_allowlist(TrailerAllowlist::empty()));
    assert_hash_eq(E::TrailerFramingHeader);
    assert_hash_eq(C::new());
    assert_hash_eq(allow);
    assert_hash_eq(C::new().with_trailer_allowlist(&allow));
    assert_hash_eq(pol_none);
    assert_hash_eq(pol_empty);
    assert!(pol_none != pol_empty && core::mem::size_of::<SecureEncodePolicy>() <= 336);
}

#[test]
fn secure_header_cap_uses_max_trailer_line_and_slow_trailer_single_pass() {
    let (small_cfg, v33, big_cfg, v9000) = (C::new().with_max_trailer_line(32), vec![b'a'; 33], C::new().with_max_trailer_line(10_000), vec![b'b'; 9000]);
    assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Val".as_slice(), v33.as_slice())], 1, &small_cfg), Err(E::FramingConflict));
    assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Val".as_slice(), &v33[..32])], 1, &small_cfg), Ok(F::NoBody));
    assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"example.com".as_slice()), (b"X-Big".as_slice(), v9000.as_slice())], 1, &big_cfg), Ok(F::NoBody));
    let us_cfg = C::new().with_strict_no_underscores(false);
    assert_eq!(
        (validate_trailers(b"X_First: ok\r\nX-Second: ok2\r\n", &us_cfg), validate_trailers(b"X_First: ok\r\nContent-Length: 5\r\n", &us_cfg), validate_trailers(b"X_First: bad\x01\r\nX-Second: ok\r\n", &us_cfg)),
        (Ok(()), Err(E::TrailerFramingHeader), Err(E::TrailerMalformedValue))
    );
}

#[test]
fn compact_outbound_trailer_policies_size_and_enforcement() {
    assert!(core::mem::size_of::<C>() < 112 && core::mem::size_of::<SecureAllowlistEncodePolicy<'_>>() < 112);
    let (cfg, mut buf) = (C::new().with_max_trailers(2).with_max_trailer_name(16), [0u8; 128]);
    let (mut ce, mut sink) = (marbhttp_body::ChunkedEncoder::with_policy(cfg), SliceSink::new(&mut buf));
    assert_eq!(
        (
            ce.finish_with_trailers([(b"Content-Length".as_slice(), b"5".as_slice())], &mut sink),
            ce.finish_with_trailers([(b"X_Bad".as_slice(), b"1".as_slice())], &mut sink),
            ce.finish_with_trailers([(b"X-Too-Long-Trailer-Name".as_slice(), b"1".as_slice())], &mut sink)
        ),
        (Err(EE::ForbiddenTrailer), Err(EE::ForbiddenTrailer), Err(EE::InvalidTrailerName))
    );
    assert_eq!((ce.finish_with_trailers([(b"X-Ok".as_slice(), b"1".as_slice())], &mut sink), sink.as_slice()), (Ok(14), b"0\r\nX-Ok: 1\r\n\r\n".as_slice()));
    let (mut be, mut sink2) = (marbhttp_body::BodyEncoder::with_policy(F::Chunked, cfg), SliceSink::new(&mut buf));
    be.write(b"hi", &mut sink2).unwrap();
    assert_eq!(
        (be.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice()), (b"X-B", b"2"), (b"X-C", b"3")], &mut sink2), be.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut sink2)),
        (Err(EE::ForbiddenTrailer), Ok(13))
    );
    let allow = TrailerAllowlist::from_slice(&[b"X-Digest"]);
    let pol = cfg.with_encode_allowlist(&allow);
    assert_hash_eq(pol);
    assert!(SecureAllowlistEncodePolicy::default().allowlist.is_none() && pol == SecureAllowlistEncodePolicy::with_allowlist(cfg, &allow));
    let (mut ce2, mut sink3) = (pol.chunked_encoder(), SliceSink::new(&mut buf));
    assert_eq!(
        (ce2.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut sink3), ce2.finish_with_trailers([(b"x-digest".as_slice(), b"sha256".as_slice())], &mut sink3), sink3.as_slice()),
        (Err(EE::ForbiddenTrailer), Ok(23), b"0\r\nx-digest: sha256\r\n\r\n".as_slice())
    );
    let (mut be2, mut sink4) = (pol.body_encoder(F::Chunked), SliceSink::new(&mut buf));
    assert_eq!((be2.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], &mut sink4), be2.finish_with_trailers([(b"X-Digest".as_slice(), b"ok".as_slice())], &mut sink4)), (Err(EE::ForbiddenTrailer), Ok(19)));
    let mut rte: ResumableTrailerEncoder<'_, SecureAllowlistEncodePolicy<'_>> = pol.resumable_trailers(&[(b"X-Other", b"1")]);
    assert_eq!(rte.write_to(&mut buf), Err(EE::ForbiddenTrailer));
    let n = pol.resumable_trailers(&[(b"X-Digest", b"ok")]).write_to(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"0\r\nX-Digest: ok\r\n\r\n");
    let (opt_some, opt_none) = (cfg.with_optional_encode_allowlist(Some(&allow)), cfg.with_optional_encode_allowlist(None));
    assert!(opt_some == pol && opt_none.allowlist.is_none());
    let (r_none, out_none) = with_sink::<128, _>(|s| opt_none.chunked_encoder().finish_with_trailers([(b"X-Any".as_slice(), b"1".as_slice())], s));
    assert_eq!((r_none, out_none.as_slice()), (Ok(15), b"0\r\nX-Any: 1\r\n\r\n".as_slice()));
}

#[test]
fn finish_with_allowed_trailers_intersects_policy_and_fails_closed_on_overflow() {
    static POLICY_ALLOW: &[&[u8]] = &[b"X-Alpha", b"X-Beta"];
    let (rt, empty) = (&[b"X-Beta".as_slice(), b"X-Gamma".as_slice()], [(&b""[..], &b""[..]); 0]);
    assert_enc_err(128, EE::ForbiddenTrailer, |s| SecureChunkedEncoder::new().with_trailer_allowlist(TOO_MANY_17).finish_with_allowed_trailers([(b"ETag".as_slice(), b"1".as_slice())], &[b"ETag"], s));
    assert_enc_err(128, EE::ForbiddenTrailer, |s| SecureBodyEncoder::new(F::Chunked).with_trailer_allowlist(TOO_MANY_17).finish_with_allowed_trailers([(b"ETag".as_slice(), b"1".as_slice())], &[b"ETag"], s));
    fn check_policy_intersect(mut f: impl FnMut((&[u8], &[u8]), &mut SliceSink<'_>) -> Result<usize, EE>) {
        for bad in [b"X-Alpha".as_slice(), b"X-Gamma"] {
            assert_enc_err(128, EE::ForbiddenTrailer, |s| f((bad, b"1"), s));
        }
        let (r, out) = with_sink::<128, _>(|s| f((b"X-Beta", b"ok"), s));
        assert_eq!((r, out.as_slice()), (Ok(17), b"0\r\nX-Beta: ok\r\n\r\n".as_slice()));
    }
    let (mut ce, mut be) = (SecureChunkedEncoder::new().with_trailer_allowlist(POLICY_ALLOW), SecureBodyEncoder::new(F::Chunked).with_trailer_allowlist(POLICY_ALLOW));
    check_policy_intersect(|kv, s| ce.finish_with_allowed_trailers([kv], rt, s));
    check_policy_intersect(|kv, s| be.finish_with_allowed_trailers([kv], rt, s));

    let (r_e, out_e) = with_sink::<128, _>(|s| encode_chunk_end_with_trailers_config(empty, &C::new(), Some(&[b"X-Ok".as_slice()]), s));
    assert_eq!((r_e, out_e.as_slice()), (Ok(5), b"0\r\n\r\n".as_slice()));
    assert_enc_err(128, EE::ForbiddenTrailer, |s| encode_chunk_end_with_trailers_config(empty, &C::new(), Some(TOO_MANY_17), s));
    assert_eq!(with_sink::<128, _>(|s| SecureChunkedEncoder::new().finish_with_allowed_trailers(empty, &[b"X-Ok"], s)).0, Ok(5));
    assert_enc_err(128, EE::ForbiddenTrailer, |s| SecureChunkedEncoder::new().finish_with_allowed_trailers(empty, TOO_MANY_17, s));
    assert_eq!(with_sink::<128, _>(|s| SecureBodyEncoder::new(F::Chunked).finish_with_allowed_trailers(empty, &[b"X-Ok"], s)).0, Ok(5));
    assert_enc_err(128, EE::ForbiddenTrailer, |s| SecureBodyEncoder::new(F::Chunked).finish_with_allowed_trailers(empty, TOO_MANY_17, s));
}

#[test]
fn extend_from_trailer_header_is_atomic_on_error_and_fails_closed_on_overflow() {
    let mut allow = TrailerAllowlist::empty();
    for (hdr, err) in [(b"X-Good, Content-Length".as_slice(), E::TrailerFramingHeader), (b"X-Good, Bad Name", E::TrailerMalformedName)] {
        assert_eq!(allow.extend_from_trailer_header(hdr), Err(err));
        assert!(!allow.contains(b"X-Good") && !allow.is_overflowed());
    }
    allow.extend_from_trailer_header(b"X-Existing").unwrap();
    assert_eq!(allow.extend_from_trailer_header(b"X-New, Host"), Err(E::TrailerFramingHeader));
    assert!(allow.contains(b"X-Existing") && !allow.contains(b"X-New") && !allow.is_overflowed());
    assert_eq!(allow.extend_from_trailer_header(b"X-01, X-02, X-03, X-04, X-05, X-06, X-07, X-08, X-09, X-10, X-11, X-12, X-13, X-14, X-15, X-16"), Err(E::MalformedTrailer));
    assert!(allow.is_overflowed() && !allow.contains(b"X-Existing") && !allow.contains(b"X-01"));
}

#[test]
fn secure_encoder_wrappers_cover_all_encode_error_variants() {
    let mut ce = SecureChunkedEncoder::new();
    assert_enc_err(4, EE::SinkOverflow, |s| ce.write_chunk(b"hello", s));
    for (n, v, e) in [(b"Bad Name".as_slice(), b"v".as_slice(), EE::InvalidTrailerName), (b"X-Ok", b"bad\r\n", EE::InvalidTrailerValue), (b"Host", b"evil", EE::ForbiddenTrailer)] {
        assert_enc_err(64, e, |s| ce.finish_with_trailers([(n, v)], s));
    }
    assert_eq!(with_sink::<64, _>(|s| ce.finish(s)).0, Ok(5));
    assert_enc_err(64, EE::AlreadyFinished, |s| ce.write_chunk(b"x", s));
    let mut be = SecureBodyEncoder::new(F::ContentLength(4));
    assert_enc_err(64, EE::LengthOverflow, |s| be.write(b"12345", s));
    assert_eq!(with_sink::<64, _>(|s| be.write(b"12", s)).0, Ok(2));
    assert_enc_err(64, EE::IncompleteBody, |s| be.finish(s));
    assert_eq!((SecureBodyEncoder::for_response(1, 204, M::Other, Some(5)), SecureBodyEncoder::for_request(0, None, true)), (Err(EE::InvalidFraming), Err(EE::InvalidFraming)));
}

#[test]
fn short_trailer_long_names_and_max_trailer_name_cap_regressions() {
    let cfg = C::new();
    for &(name, ok) in &[(b"Content-Signature".as_slice(), true), (b"X-Checksum-SHA256", true), (b"If-Modified-Since", false)] {
        let (line, wire) = ([name, b": ok\r\n"].concat(), [b"0\r\n".as_slice(), name, b": ok\r\n\r\n"].concat());
        let exp = if ok { (Ok(()), Ok(wire.len())) } else { (Err(E::TrailerFramingHeader), Err(E::TrailerFramingHeader)) };
        assert_eq!((validate_trailers(&line, &cfg), decode_secure_chunked_with(&wire, &cfg, |_| {})), exp);
    }
    assert_eq!(
        (validate_trailers(b"X-LongHeaderName_A: ok\r\n", &cfg), validate_trailers(b"Content-Signature: \x01\r\n", &cfg), validate_trailers(b"X-VeryLongNameNoC\r\nA: b\r\n", &cfg)),
        (Err(E::TrailerUnderscore), Err(E::TrailerMalformedValue), Err(E::MalformedTrailer))
    );
    let allow = TrailerAllowlist::from_slice(&[b"X-Allowed"]);
    for name_len in [257usize, 512, 2048, 8000] {
        let line = [&vec![b'x'; name_len][..], b": v\r\n"].concat();
        let wire = [b"0\r\n".as_slice(), &line, b"\r\n"].concat();
        assert_eq!(
            (validate_trailers(&line, &cfg), validate_trailers_with_allowlist(&line, &cfg, &allow), decode_secure_chunked_with(&wire, &cfg, |_| {}), SecureChunkedDecoder::new(cfg).step(&wire)),
            (Err(E::TrailerMalformedName), Err(E::TrailerMalformedName), Err(E::TrailerMalformedName), Err(E::TrailerMalformedName))
        );
        assert_eq!(SecureTrailerIter::new(&line, cfg).try_fold(0usize, |acc, r| r.map(|_| acc + 1)), Err(E::TrailerMalformedName));
    }
    assert_eq!((validate_trailers(&[&vec![b'x'; 256][..], b": ok\r\n"].concat(), &cfg), validate_trailers(b"X: 1\r\n", &cfg.with_max_trailer_name(0))), (Ok(()), Err(E::TrailerMalformedName)));
    assert_eq!(
        (
            validate_trailers(b"X-TooLongLineForMaxLine: 1\r\n", &cfg.with_max_trailer_name(usize::MAX).with_max_trailer_line(16)),
            validate_trailers(b"X-NoColon\r\n", &cfg),
            SecureChunkedDecoder::new(cfg).step(b"0\r\nX-Partial")
        ),
        (Err(E::MalformedTrailer), Err(E::MalformedTrailer), Ok(Step::Incomplete { consumed: 3 }))
    );
}

#[test]
fn fused_allowlist_classification_precedence_and_non_known_forbidden_parity() {
    let (cfg, non_known_forbidden) = (C::new(), [b"Warning".as_slice(), b"Keep-Alive", b"Proxy-Connection", b"Authentication-Info", b"Proxy-Authentication-Info"]);
    let mut diff_count = 0usize;
    for name in all_forbidden() {
        assert!(is_forbidden_trailer_name(name));
        if classify_known_header(name).is_none() {
            assert!(non_known_forbidden.iter().any(|&k| k.eq_ignore_ascii_case(name)));
            diff_count += 1;
        }
    }
    assert_eq!(diff_count, 5);
    let forbidden_6 = [b"Content-Length".as_slice(), b"Warning", b"Keep-Alive", b"Proxy-Connection", b"Authentication-Info", b"Proxy-Authentication-Info"];
    let (allow_empty, allow_with_forbidden) = (TrailerAllowlist::empty(), TrailerAllowlist::from_slice(&forbidden_6));
    for allow in [&allow_empty, &allow_with_forbidden] {
        let acfg = cfg.with_trailer_allowlist(allow);
        for &name in &forbidden_6 {
            let (line, wire) = ([name, b": 1\r\n"].concat(), [b"0\r\n".as_slice(), name, b": 1\r\n\r\n"].concat());
            assert_eq!(
                (validate_trailers_with_allowlist(&line, &cfg, allow), acfg.decode_chunked_with(&wire, |_| {}), acfg.trailer_iter(&line).next()),
                (Err(E::TrailerFramingHeader), Err(E::TrailerFramingHeader), Some(Err(E::TrailerFramingHeader)))
            );
            assert_enc_err(64, EE::ForbiddenTrailer, |s| cfg.with_encode_allowlist(allow).chunked_encoder().finish_with_trailers([(name, b"1".as_slice())], s));
        }
    }
    let allow_cl = TrailerAllowlist::empty().with_known(KnownHeader::ContentLanguage);
    assert_eq!(
        (
            validate_trailers_with_allowlist(b"Content-Language: en\r\n", &cfg, &allow_cl),
            cfg.with_trailer_allowlist(&allow_cl).decode_chunked_with(b"0\r\nContent-Language: en\r\n\r\n", |_| {}),
            with_sink::<64, _>(|s| cfg.with_encode_allowlist(&allow_cl).chunked_encoder().finish_with_trailers([(b"Content-Language".as_slice(), b"en".as_slice())], s)).0
        ),
        (Ok(()), Ok(27), Ok(27))
    );
}

#[test]
fn compact_secure_encoder_constructor_parity_and_sizes() {
    let (cfg, allow, mut buf) = (C::new(), TrailerAllowlist::from_slice(&[b"X-Sig"]), [0u8; 64]);
    let pol = cfg.with_encode_allowlist(&allow);
    assert!(core::mem::size_of::<CompactSecureChunkedEncoder<'_>>() <= 96 && core::mem::size_of::<CompactSecureBodyEncoder<'_>>() <= 96);
    let mut ce: marbhttp_body::ChunkedEncoder<C> = cfg.chunked_encoder();
    assert_eq!(with_sink::<64, _>(|s| ce.finish_with_trailers([(b"X-Any".as_slice(), b"1".as_slice())], s)).0, Ok(15));
    let mut be = cfg.for_response(1, 200, M::Other, None).unwrap();
    assert_eq!((be.framing(), cfg.for_request(1, Some(4), false).unwrap().framing()), (F::Chunked, F::ContentLength(4)));
    assert_enc_err(64, EE::ForbiddenTrailer, |s| be.finish_with_trailers([(b"Host".as_slice(), b"bad".as_slice())], s));
    let trls = [(b"X-Ok".as_slice(), b"1".as_slice())];
    let mut rt = cfg.resumable_trailers(&trls);
    assert!(rt.write_to(&mut buf).unwrap() > 0 && rt.is_finished());
    let (mut ace, mut abe): (CompactSecureChunkedEncoder<'_>, CompactSecureBodyEncoder<'_>) = (pol.chunked_encoder(), pol.for_response(1, 200, M::Other, None).unwrap());
    assert_enc_err(64, EE::ForbiddenTrailer, |s| ace.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], s));
    assert_eq!((with_sink::<64, _>(|s| abe.finish_with_trailers([(b"X-Sig".as_slice(), b"ok".as_slice())], s)).0, pol.for_request(1, None, true).unwrap().framing()), (Ok(16), F::Chunked));
    #[cfg(feature = "std")]
    {
        let (mut w, mut aw): (_, CompactSecureBodyWriter<'_, Vec<u8>>) = (cfg.body_writer(Vec::new(), F::Chunked), pol.body_writer(Vec::new(), F::Chunked));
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
    let dec = || sbd(F::Chunked, C::new());
    let val = vec![b'x'; 8185];
    let wire = [b"2\r\nok\r\n0\r\nX-Sig: ".as_slice(), &val, b"\r\n\r\nNEXT"].concat();
    let (mut reader, mut out) = (SecureBodyReader::<_>::new(Cursor::new(wire), dec()), Vec::new());
    reader.read_to_end(&mut out).unwrap();
    assert!(out == b"ok" && reader.trailers() == [(b"X-Sig".to_vec(), val)]);
    let mut rem = reader.buffered().to_vec();
    reader.into_inner().0.read_to_end(&mut rem).unwrap();
    assert_eq!(rem, b"NEXT");
    let mut rb = SecureBodyReader::<_>::new(Cursor::new(b"2\r\nhi\r\n0\r\nContent-Length: 5\r\n\r\n".as_slice()), dec());
    assert_io_err(&rb.read_to_end(&mut Vec::new()).unwrap_err(), ErrorKind::InvalidData, &E::TrailerFramingHeader);
    let mut rd = SecureBodyReader::<_>::with_prefill(Cursor::new(b"0\r\n\r\nNEXT2".as_slice()), dec(), b"4\r\ndata\r\n");
    assert!(rd.drain(64).unwrap() && rd.decoder().can_keep_alive() && rd.buffered() == b"NEXT2");
}

#[test]
fn trailer_allowlist_o1_hash_table_8b_alignment_rollback_and_dual_compact_finish() {
    assert!(core::mem::align_of::<TrailerAllowlist<'_>>() == core::mem::align_of::<u64>() && core::mem::size_of::<CompactSecureChunkedEncoder<'_>>() <= 96 && core::mem::size_of::<CompactSecureBodyEncoder<'_>>() <= 96);
    let owned: Vec<Vec<u8>> = (0..16).map(|i| format!("X-Custom-{i:02}").into_bytes()).collect();
    let names: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let allow = TrailerAllowlist::try_from_slice(&names).unwrap();
    for &n in &names {
        let lower: Vec<u8> = n.iter().map(|b| b.to_ascii_lowercase()).collect();
        assert!(allow.contains(n) && allow.contains(&lower));
    }
    assert!(!allow.contains(b"X-Custom-16") && !allow.contains(b"X-Custom-99"));
    let mut base = TrailerAllowlist::from_trailer_header(b"X-One, X-Two, ETag").unwrap();
    let snapshot = base;
    assert_eq!((base.extend_from_trailer_header(b"X-Three, X-Four, Host"), base), (Err(E::TrailerFramingHeader), snapshot));
    assert_hash_eq(base);
    assert_eq!((base.extend_from_trailer_header(b"X-Three, Bad Name"), base), (Err(E::TrailerMalformedName), snapshot));
    assert!(base.contains(b"x-one") && base.contains(b"x-two") && base.contains(b"etag") && !base.contains(b"x-three"));
    let (policy_allow, runtime_allow) =
        (TrailerAllowlist::from_slice(&[b"X-Shared", b"X-Only-Policy"]).with_known(KnownHeader::ETag), TrailerAllowlist::from_slice(&[b"X-Shared", b"X-Only-Runtime"]).with_known(KnownHeader::ETag));
    let pol = SecureAllowlistEncodePolicy::with_allowlist(C::new(), &policy_allow);
    let mut ce = pol.chunked_encoder();
    assert_enc_err(128, EE::ForbiddenTrailer, |s| SecureAllowlistEncodePolicy::finish_chunked_with_allowed_trailers(&mut ce, [(b"X-Only-Policy".as_slice(), b"1".as_slice())], &runtime_allow, s));
    assert_enc_err(128, EE::ForbiddenTrailer, |s| SecureAllowlistEncodePolicy::finish_chunked_with_allowed_trailers(&mut ce, [(b"X-Only-Runtime".as_slice(), b"1".as_slice())], &runtime_allow, s));
    let out1 = enc_with(128, |s| SecureAllowlistEncodePolicy::finish_chunked_with_allowed_trailers(&mut ce, [(b"X-Shared".as_slice(), b"ok".as_slice()), (b"ETag".as_slice(), b"\"v1\"".as_slice())], &runtime_allow, s));
    assert_eq!(out1, b"0\r\nX-Shared: ok\r\nETag: \"v1\"\r\n\r\n");
    let mut be = pol.body_encoder(F::Chunked);
    let out2 = enc_with(128, |s| SecureAllowlistEncodePolicy::finish_body_with_allowed_trailers(&mut be, [(b"X-Shared".as_slice(), b"2".as_slice())], &runtime_allow, s));
    assert_eq!(out2, b"0\r\nX-Shared: 2\r\n\r\n");
}

#[test]
fn secure_body_decoder_interleaved_max_body_no_bypass_or_underflow() {
    let (chunk, mut dec) = (b"10\r\n0123456789abcdef\r\n", sbd(F::Chunked, C::new().with_max_body(48)));
    let wire = [chunk.repeat(4), b"0\r\n\r\n".to_vec()].concat();
    let Step::Data { consumed: c1, .. } = dec.step(&wire).unwrap() else { panic!() };
    let Step::Data { consumed: c2, .. } = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap() else { panic!() };
    let Step::Data { consumed: c3, .. } = dec.step(&wire[c1 + c2..]).unwrap() else { panic!() };
    assert_eq!((dec.total_decoded(), dec.step(&wire[c1 + c2 + c3..])), (48, Err(E::BodyTooLarge)));
    assert!(dec.is_errored() && dec.finish_eof() == Err(E::BodyTooLarge));
    dec.reset(F::Chunked).unwrap();
    assert_eq!(dec.drain(&wire, chunk.len()).unwrap(), DrainStep::LimitExceeded { consumed: chunk.len() });
    let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
    let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
    assert_eq!((dec.total_decoded(), dec.step(&wire[chunk.len() + a + b..])), (48, Err(E::BodyTooLarge)));
}

#[test]
fn max_custom_allowlist_boundary_enforced() {
    assert_eq!(MAX_CUSTOM_ALLOWLIST, 16);
    let names: Vec<Vec<u8>> = (0..=MAX_CUSTOM_ALLOWLIST).map(|i| format!("X-Max-{i:02}").into_bytes()).collect();
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let ok = TrailerAllowlist::try_from_slice(&refs[..MAX_CUSTOM_ALLOWLIST]).unwrap();
    assert!(ok.contains(refs[0]) && ok.contains(refs[MAX_CUSTOM_ALLOWLIST - 1]) && !ok.contains(refs[MAX_CUSTOM_ALLOWLIST]));
    assert_eq!(TrailerAllowlist::try_from_slice(&refs), Err(EE::ForbiddenTrailer));
}

#[test]
fn secure_trailer_single_pass_underscore_and_malformed_precedence() {
    let (cfg, allow_us) = (C::new(), C::new().with_strict_no_underscores(false));
    for (raw, c, exp) in [
        (b"Content_Length: 1\r\n".as_slice(), cfg, Err(E::TrailerFramingHeader)),
        (b"X_Custom: 1\r\n", cfg, Err(E::TrailerUnderscore)),
        (b"X_Bad Name: 1\r\n", cfg, Err(E::TrailerUnderscore)),
        (b"Bad Name_X: 1\r\n", cfg, Err(E::TrailerUnderscore)),
        (b"Bad Name: 1\r\n", cfg, Err(E::TrailerMalformedName)),
        (b"X_Custom: 1\r\n", allow_us, Ok(())),
        (b"X_Bad Name: 1\r\n", allow_us, Err(E::TrailerMalformedName)),
        (b"Bad Name_X: 1\r\n", allow_us, Err(E::TrailerMalformedName)),
    ] {
        assert_eq!(validate_trailers(raw, &c), exp);
    }
}

#[test]
fn seeded_trailer_allowlist_semantic_eq_hash_and_compact_default_encoders() {
    assert!(core::mem::size_of::<TrailerAllowlist<'_>>() <= 304);
    assert!(core::mem::size_of::<SecureEncodePolicy>() <= 320);
    assert!(core::mem::size_of::<SecureChunkedEncoder>() <= 96);
    assert!(core::mem::size_of::<SecureBodyEncoder>() <= 96);

    let a1 = TrailerAllowlist::from_slice_with_seed(&[b"X-Alpha", b"X-Beta", b"ETag"], 0x1111_2222_3333_4444);
    let a2 = TrailerAllowlist::from_slice_with_seed(&[b"etag", b"x-beta", b"x-alpha"], 0x9999_AAAA_BBBB_CCCC);
    let a3 = TrailerAllowlist::from_trailer_header_with_seed(b"X-Beta, ETag, X-Alpha", 0xDEAD_BEEF_CAFE_BABE).unwrap();
    let a_diff = TrailerAllowlist::from_slice_with_seed(&[b"X-Alpha", b"X-Gamma", b"ETag"], 0x1111_2222_3333_4444);

    assert_eq!(a1, a2);
    assert_eq!(a1, a3);
    assert_ne!(a1, a_diff);
    assert!(a1.contains(b"x-alpha") && a2.contains(b"X-BETA") && a3.contains(b"ETag"));

    #[cfg(feature = "std")]
    {
        use core::hash::{Hash, Hasher};
        let hash_of = |v: &TrailerAllowlist<'_>| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            v.hash(&mut h);
            h.finish()
        };
        assert_eq!(hash_of(&a1), hash_of(&a2));
        assert_eq!(hash_of(&a1), hash_of(&a3));
    }

    // Default compact encoders transition smoothly to allowlist-carrying policy.
    let mut ce = SecureChunkedEncoder::new().with_compiled_allowlist(TrailerAllowlist::from_slice(&[b"X-Digest"]));
    assert_enc_err(64, EE::ForbiddenTrailer, |s| ce.finish_with_trailers([(b"X-Other".as_slice(), b"1".as_slice())], s));
    let (r_ok, out_ok) = with_sink::<64, _>(|s| ce.finish_with_trailers([(b"X-Digest".as_slice(), b"ok".as_slice())], s));
    assert_eq!((r_ok, out_ok.as_slice()), (Ok(19), b"0\r\nX-Digest: ok\r\n\r\n".as_slice()));
}

#[test]
fn trailer_allowlist_custom_known_mixed_and_swar_lookup() {
    let sc = SecureBodyConfig::new();

    // Custom-only (1, 2, 8, and full 16 entries) skips known-header classification.
    let c2 = TrailerAllowlist::from_slice(&[b"X-Checksum-Sha256", b"X-Trace-Id"]);
    assert!(c2.contains(b"x-checksum-sha256") && c2.contains(b"X-TRACE-ID"));
    assert!(!c2.contains(b"x-checksum-sha255") && !c2.contains(b"ETag") && !c2.contains(b"X-Trace-Id2"));
    assert_eq!(validate_trailers_with_allowlist(b"X-Checksum-Sha256: abc\r\nX-Trace-Id: 42\r\n", &sc, &c2), Ok(()));
    assert_eq!(validate_trailers_with_allowlist(b"ETag: \"v1\"\r\n", &sc, &c2), Err(E::TrailerNotAllowed));

    let names16: [&[u8]; 16] = [
        b"X-Custom-Header-00",
        b"X-Custom-Header-01",
        b"X-Custom-Header-02",
        b"X-Custom-Header-03",
        b"X-Custom-Header-04",
        b"X-Custom-Header-05",
        b"X-Custom-Header-06",
        b"X-Custom-Header-07",
        b"X-Custom-Header-08",
        b"X-Custom-Header-09",
        b"X-Custom-Header-10",
        b"X-Custom-Header-11",
        b"X-Custom-Header-12",
        b"X-Custom-Header-13",
        b"X-Custom-Header-14",
        b"X-Custom-Header-15",
    ];
    let c16 = TrailerAllowlist::try_from_slice(&names16).unwrap();
    for n in names16 {
        assert!(c16.contains(n));
    }
    assert!(c16.contains(b"x-custom-header-15") && !c16.contains(b"x-custom-header-16"));

    // Known-only allowlist.
    let known = TrailerAllowlist::from_slice(&[b"ETag", b"Server-Timing"]);
    assert!(known.contains(b"etag") && known.contains(b"SERVER-TIMING") && !known.contains(b"X-Custom"));
    assert_eq!(validate_trailers_with_allowlist(b"ETag: \"1\"\r\nServer-Timing: db;dur=1\r\n", &sc, &known), Ok(()));
    assert_eq!(validate_trailers_with_allowlist(b"X-Custom: 1\r\n", &sc, &known), Err(E::TrailerNotAllowed));

    // Mixed known + custom allowlist.
    let mixed = TrailerAllowlist::from_slice(&[b"ETag", b"X-Digest-Sha256"]);
    assert_eq!(validate_trailers_with_allowlist(b"etag: \"1\"\r\nx-digest-sha256: abcd\r\n", &sc, &mixed), Ok(()));
    assert_eq!(validate_trailers_with_allowlist(b"Server-Timing: db;dur=1\r\n", &sc, &mixed), Err(E::TrailerNotAllowed));

    // Inline (<=4) deduplication, 4->5 promotion, and atomic rollback across the promotion boundary.
    let inline4 = TrailerAllowlist::try_from_slice(&[b"X-A", b"x-a", b"X-B", b"X-C", b"X-D", b"x-d"]).unwrap();
    for h in [b"x-a".as_slice(), b"X-B", b"x-c", b"X-D"] {
        assert!(inline4.contains(h));
    }
    assert!(!inline4.contains(b"X-E"));

    let mut promoted = inline4;
    assert_eq!(promoted.extend_from_trailer_header(b"X-E, X-F, Content-Length"), Err(E::TrailerFramingHeader));
    assert_eq!(promoted, inline4);
    assert!(!promoted.contains(b"X-E") && !promoted.contains(b"X-F"));

    promoted.extend_from_trailer_header(b"X-E, X-F").unwrap();
    for h in [b"X-A".as_slice(), b"X-B", b"X-C", b"X-D", b"X-E", b"X-F"] {
        assert!(promoted.contains(h));
    }
    assert_eq!(promoted.extend_from_trailer_header(b"X-G, Bad Header"), Err(E::TrailerMalformedName));
    assert!(!promoted.contains(b"X-G") && promoted.contains(b"X-F"));
}

#[test]
fn trailer_allowlist_probe_wrap_regression() {
    let names16: [&[u8]; 16] = [
        b"X-Wrap-Header-00",
        b"X-Wrap-Header-01",
        b"X-Wrap-Header-02",
        b"X-Wrap-Header-03",
        b"X-Wrap-Header-04",
        b"X-Wrap-Header-05",
        b"X-Wrap-Header-06",
        b"X-Wrap-Header-07",
        b"X-Wrap-Header-08",
        b"X-Wrap-Header-09",
        b"X-Wrap-Header-10",
        b"X-Wrap-Header-11",
        b"X-Wrap-Header-12",
        b"X-Wrap-Header-13",
        b"X-Wrap-Header-14",
        b"X-Wrap-Header-15",
    ];
    let lower16: [&[u8]; 16] = [
        b"x-wrap-header-00",
        b"x-wrap-header-01",
        b"x-wrap-header-02",
        b"x-wrap-header-03",
        b"x-wrap-header-04",
        b"x-wrap-header-05",
        b"x-wrap-header-06",
        b"x-wrap-header-07",
        b"x-wrap-header-08",
        b"x-wrap-header-09",
        b"x-wrap-header-10",
        b"x-wrap-header-11",
        b"x-wrap-header-12",
        b"x-wrap-header-13",
        b"x-wrap-header-14",
        b"x-wrap-header-15",
    ];
    let header16 = concat!(
        "X-Wrap-Header-00, X-Wrap-Header-01, X-Wrap-Header-02, X-Wrap-Header-03, ",
        "X-Wrap-Header-04, X-Wrap-Header-05, X-Wrap-Header-06, X-Wrap-Header-07, ",
        "X-Wrap-Header-08, X-Wrap-Header-09, X-Wrap-Header-10, X-Wrap-Header-11, ",
        "X-Wrap-Header-12, X-Wrap-Header-13, X-Wrap-Header-14, X-Wrap-Header-15"
    )
    .as_bytes();

    // Sweep explicit seeds to deterministically exercise collisions across all 24-slot wrap boundaries (including 7 -> 8 and 23 -> 0).
    for seed in 1u64..=512 {
        // 1. promote_to_hash_table via try_from_slice_with_seed (4 inline -> 16 hash-table entries).
        let full = TrailerAllowlist::try_from_slice_with_seed(&names16, seed).unwrap();
        for i in 0..16 {
            assert!(full.contains(names16[i]), "seed {seed}: missing promoted entry {i}");
            assert!(full.contains(lower16[i]), "seed {seed}: missing promoted lowercase entry {i}");
        }
        assert!(!full.contains(b"X-Wrap-Header-16"));

        // 2. promote_to_hash_table via from_trailer_header_with_seed (16 entries).
        let from_hdr = TrailerAllowlist::from_trailer_header_with_seed(header16, seed).unwrap();
        assert_eq!(from_hdr, full);
        for (i, &name) in names16.iter().enumerate() {
            assert!(from_hdr.contains(name), "seed {seed}: missing header entry {i}");
        }

        // 3. rollback_extend rebuilding a densely populated hash table (15/24 slots -> insert_slot on all 15 entries).
        let base15 = TrailerAllowlist::try_from_slice_with_seed(&names16[..15], seed).unwrap();
        let mut rolled = base15;
        assert_eq!(rolled.extend_from_trailer_header(b"X-Wrap-Header-15, Content-Length"), Err(E::TrailerFramingHeader));
        assert_eq!(rolled, base15);
        for i in 0..15 {
            assert!(rolled.contains(names16[i]), "seed {seed}: missing entry {i} after framing rollback");
            assert!(rolled.contains(lower16[i]), "seed {seed}: missing lowercase entry {i} after framing rollback");
        }
        assert!(!rolled.contains(names16[15]));

        assert_eq!(rolled.extend_from_trailer_header(b"X-Wrap-Header-15, Bad Header"), Err(E::TrailerMalformedName));
        assert_eq!(rolled, base15);
        for (i, &name) in names16.iter().enumerate().take(15) {
            assert!(rolled.contains(name), "seed {seed}: missing entry {i} after malformed-name rollback");
        }
        assert!(!rolled.contains(names16[15]));

        // 4. Subsequent valid extend after rollback succeeds and preserves all 16 entries.
        rolled.extend_from_trailer_header(b"X-Wrap-Header-15").unwrap();
        assert_eq!(rolled, full);
        for (i, &name) in names16.iter().enumerate() {
            assert!(rolled.contains(name), "seed {seed}: missing entry {i} after post-rollback extend");
        }
    }
}

#[test]
fn secure_body_decoder_batch_slices_forbidden_trailers_and_latching() {
    let cfg = C::new().with_max_body(1024);
    let wire = b"4\r\nTEST\r\n4\r\nBODY\r\n0\r\nX-Checksum: ok\r\n\r\n";
    let mut dec = sbd(F::Chunked, cfg);
    let mut out = [&[][..]; 4];
    let step = dec.decode_batch_slices(wire, &mut out).unwrap();
    assert_eq!((step.slices, step.consumed, step.finished, step.trailers), (2, wire.len(), true, b"X-Checksum: ok\r\n".as_slice()));
    assert_eq!((out[0], out[1]), (b"TEST".as_slice(), b"BODY".as_slice()));

    // Forbidden framing header in trailer rejects and latches TrailerFramingHeader.
    let bad = b"4\r\nTEST\r\n0\r\nContent-Length: 4\r\n\r\n";
    let mut bad_dec = sbd(F::Chunked, cfg);
    assert_eq!(bad_dec.decode_batch_slices(bad, &mut out), Err(E::TrailerFramingHeader));
    assert_eq!(bad_dec.decode_batch_slices(b"0\r\n\r\n", &mut out), Err(E::TrailerFramingHeader));

    // CloseDelimited max_body enforcement & latching.
    let mut cd = sbd(F::CloseDelimited, C::new().with_max_body(4));
    assert_eq!(cd.decode_batch_slices(b"ab", &mut out).unwrap().slices, 1);
    assert_eq!(cd.decode_batch_slices(b"cde", &mut out), Err(E::BodyTooLarge));
    assert_eq!(cd.decode_batch_slices(b"x", &mut out), Err(E::BodyTooLarge));

    #[cfg(feature = "std")]
    {
        let mut iov = [std::io::IoSlice::new(&[]); 4];
        let mut sdec = sbd(F::Chunked, cfg);
        let is = sdec.decode_batch_io_slices(wire, &mut iov).unwrap();
        assert_eq!((is.slices, is.consumed, is.finished), (2, wire.len(), true));
        let mut buf = Vec::new();
        assert_eq!(buf.write_vectored(&iov[..is.slices]).unwrap(), 8);
        assert_eq!(buf, b"TESTBODY");
    }
}
