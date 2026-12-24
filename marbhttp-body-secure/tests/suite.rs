#[path = "../../marbhttp-body/tests/common/mod.rs"]
mod common;

use common::*;
use marbhttp_body_secure::*;
use marbhttp_header_secure::{SecureMetadata as SM, SecureOutcome as SO, SecureResponseOutcome as SRO, Span};
use {RequestMethod as M, SecureBodyConfig as C, SecureBodyError as E, SecureFraming as F};

const ALL_FORBIDDEN: &[&[u8]] = &[
    b"TE",
    b"Age",
    b"Via",
    b"Date",
    b"Host",
    b"Vary",
    b"Range",
    b"Cookie",
    b"Expect",
    b"Pragma",
    b"Expires",
    b"Trailer",
    b"Upgrade",
    b"Warning",
    b"If-Match",
    b"If-Range",
    b"Location",
    b"Forwarded",
    b"Connection",
    b"Keep-Alive",
    b"Set-Cookie",
    b"Retry-After",
    b"Content-Type",
    b"Max-Forwards",
    b"Authorization",
    b"Cache-Control",
    b"Content-Range",
    b"If-None-Match",
    b"Content-Length",
    b"HTTP2-Settings",
    b"Content-Encoding",
    b"Content-Location",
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

fn mk_req(cl: Option<u64>, ch: bool) -> SO {
    SO::_from_meta(0, Span::default(), Span::default(), 1, 0, SM::_new(cl, ch, None, None, false, Default::default()))
}

fn mk_resp(code: u16, cl: Option<u64>, ch: bool) -> SRO {
    SRO::_from_meta(32, 1, code, Span { off: 13, len: 2 }, 1, SM::_new(cl, ch, None, None, false, Default::default()))
}

#[test]
fn policy_precedence_swar_simd_trailers_and_iter() {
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
        (b"0\r\nX-Checksum: sha256=0123456789abcdef\r\nContent-Length: 5\r\n\r\n", c, E::TrailerFramingHeader),
        (b"0\r\nX-Checksum: sha256=0123456789abcdef\r\nX_Custom: 123456789\r\n\r\n", c, E::TrailerUnderscore),
    ] {
        all_err(w, cfg, e);
    }
    // SIMD fast path (>= 32B) valid multi-trailer block including one-shot decode_secure_chunked_in_place.
    let simd_wire = b"5\r\nhello\r\n0\r\nX-Checksum: sha256=0123456789abcdef\r\nServer-Timing: db;dur=5\r\n\r\n";
    let simd_trl = b"X-Checksum: sha256=0123456789abcdef\r\nServer-Timing: db;dur=5\r\n";
    let (dec, mut ip) = (decode_secure_chunked_with_trailers(simd_wire, &c, |_| {}).unwrap(), simd_wire.to_vec());
    let ipr = decode_secure_chunked_in_place(&mut ip, &c).unwrap();
    assert_eq!(
        (dec.consumed, dec.trailers, drive_ch(simd_wire, c, usize::MAX).unwrap().2.as_slice(), ipr.body(&ip), ipr.trailers(&ip), validate_trailers(simd_trl, &c)),
        (simd_wire.len(), simd_trl.as_slice(), simd_trl.as_slice(), b"hello".as_slice(), simd_trl.as_slice(), Ok(()))
    );
    // P1 streaming quadratic-rescan DoS regression on 1-byte feeds for secure decoders.
    {
        let c8k = C::new().with_max_extension(8192).with_max_trailer_line(8192);
        let ext_w = [b"5;e=".as_slice(), &[b'x'; 8180], b"\r\nhello\r\n0\r\n\r\n"].concat();
        let trl_l = [b"X-Long: ".as_slice(), &[b'v'; 8180], b"\r\n"].concat();
        let trl_w = [b"5\r\nhello\r\n0\r\n".as_slice(), &trl_l, b"\r\n"].concat();
        assert_eq!((drive_ch(&ext_w, c8k, 1).unwrap().0, drive_ip(&ext_w, c8k, 1).unwrap().0), (b"hello".to_vec(), b"hello".to_vec()));
        assert_eq!((drive_ch(&trl_w, c8k, 1).unwrap().2, drive_ip(&trl_w, c8k, 1).unwrap().2), (trl_l.clone(), trl_l));
    }
    assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &len, |_| {}).is_ok() && decode_secure_chunked_with(b"0\r\nX-V: ok\t\x80\xff\r\n\r\n", &c, |_| {}).is_ok());
    for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
        for pos in [0usize, 1, 7, 8, 15, 17, 39] {
            let mut raw = [b"X-Swar: ".as_slice(), &[b'a'; 41], b"\r\n"].concat();
            raw[8 + pos] = ctrl;
            assert_eq!((validate_trailers(&raw, &c), SecureTrailerIter::new(&raw, c).next().unwrap()), (Err(E::TrailerMalformedValue), Err(E::TrailerMalformedValue)));
        }
    }
    [1usize, 128, 256, 257].into_iter().for_each(|n| assert_eq!(validate_trailers(&[vec![b'X'; n].as_slice(), b": v\r\n"].concat(), &c), if n <= 256 { Ok(()) } else { Err(E::TrailerMalformedName) }));
    assert_eq!((validate_trailers(b"X_Bad;1: v\r\n", &c), validate_trailers(b"X_Bad;1: v\r\n", &len)), (Err(E::TrailerUnderscore), Err(E::TrailerMalformedName)));
    let lf = b"5\nhello\n0\nX-T: v\nX-U: w\n\n";
    assert_eq!(drive_ch(lf, ns, 1).unwrap(), (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()));
    for &(raw, conf) in &[(b"".as_slice(), c), (b"grpc-status:\t 0 \r\nX-Ok:  v \t\r\n", c), (b"X-A: 1\r\nHost: bad\r\nX-C: 3\r\n", c), (b"X_Ok:  1 \r\n", len)] {
        let (mut it, mut f_out) = (SecureTrailerIter::new(raw, conf), Vec::new());
        let n_out: Vec<_> = it.by_ref().collect();
        SecureTrailerIter::new(raw, conf).for_each(|v| f_out.push(v));
        assert_eq!((f_out, it.next()), (n_out, None));
    }
}

#[test]
fn rfc9110_6_5_1_forbidden_trailers_and_checked_outbound_encoders() {
    let (strict, lenient) = (C::default(), C::new().with_strict_no_underscores(false));
    let mut enc_buf = [0u8; 128];
    for &hdr in ALL_FORBIDDEN {
        let raw = [hdr, b": val\r\n"].concat();
        assert_eq!((validate_trailers(&raw, &strict), SecureTrailerIter::new(&raw, strict).next().unwrap()), (Err(E::TrailerFramingHeader), Err(E::TrailerFramingHeader)));
        all_err(&[b"0\r\n".as_slice(), &raw, b"\r\n"].concat(), strict, E::TrailerFramingHeader);
        let obf: Vec<u8> = hdr.iter().map(|&b| if b == b'-' { b'_' } else { b.to_ascii_lowercase() }).collect();
        all_err(&[b"0\r\n".as_slice(), &obf, b": val\r\n\r\n"].concat(), lenient, E::TrailerFramingHeader);
        let mut sink = SliceSink::new(&mut enc_buf);
        assert_eq!((encode_chunk_end_with_trailers([(hdr, b"val".as_slice())], &mut sink), sink.len()), (Err(EncodeError::ForbiddenTrailer), 0));
        assert_eq!((encode_chunk_end_with_trailers_config([(obf.as_slice(), b"val".as_slice())], &lenient, Some(&[obf.as_slice()]), &mut sink), sink.len()), (Err(EncodeError::ForbiddenTrailer), 0));
    }
    for &obf in &[b"A_u_t_h_o_r_i_z_a_t_i_o_n".as_slice(), b"C_o_o_k_i_e", b"R_a_n_g_e", b"S_e_t_-_C_o_o_k_i_e", b"T_r_a_i_l_e_r"] {
        assert_eq!(validate_trailers(&[obf, b": evil\r\n"].concat(), &lenient), Err(E::TrailerFramingHeader));
        assert_eq!(encode_chunk_end_with_trailers_config([(obf, b"evil".as_slice())], &lenient, None, &mut SliceSink::new(&mut enc_buf)), Err(EncodeError::ForbiddenTrailer));
    }
    for &ok_trl in &[b"X-Checksum: sha256=abc\r\n".as_slice(), b"Server-Timing: db;dur=5\r\n", b"grpc-status: 0\r\n", b"ETag: \"v1\"\r\n", b"Digest: sha-256=xyz\r\n"] {
        assert_eq!(validate_trailers(ok_trl, &strict), Ok(()));
    }
    static ALLOW: &[&[u8]] = &[b"X-Digest", b"Server-Timing", b"Content-Length"];
    let (mut stack, mut enc) = ([0u8; 128], ChunkedEncoder::new().with_trailer_allowlist(ALLOW));
    let mut sink = SliceSink::new(&mut stack);
    assert_eq!(enc.write_chunk(b"hello", &mut sink), Ok(10));
    for bad in [b"Content-Length".as_slice(), b"X-Other", b"X_Digest"] {
        assert_eq!(enc.finish_with_trailers([(bad, b"1".as_slice())], &mut sink), Err(EncodeError::ForbiddenTrailer));
    }
    assert!(!enc.is_finished() && enc.finish_with_trailers([(b"x-digest".as_slice(), b"sha256=ok".as_slice())], &mut sink) == Ok(26));
    assert!(enc.is_finished() && enc.total_payload() == 5 && enc.wire_written() == 36);
    assert_eq!(drive_ch(sink.as_slice(), strict, 7).unwrap(), (b"hello".to_vec(), 36, b"x-digest: sha256=ok\r\n".to_vec()));

    let mut be = BodyEncoder::with_config(F::Chunked, strict.with_max_trailers(1)).with_trailer_allowlist(ALLOW);
    sink.clear();
    assert_eq!(be.write(b"ok", &mut sink), Ok(7));
    assert_eq!(be.finish_with_trailers([(b"X-Digest".as_slice(), b"a".as_slice()), (b"Server-Timing".as_slice(), b"b".as_slice())], &mut sink), Err(EncodeError::ForbiddenTrailer));
    assert_eq!((be.finish_with_allowed_trailers([(b"X-Dyn".as_slice(), b"1".as_slice())], &[b"X-Dyn"], &mut sink), be.is_finished(), drive_ch(sink.as_slice(), strict, 5).unwrap().0), (Ok(15), true, b"ok".to_vec()));

    // Secure vectored final chunk + outbound RFC 9112 framing helpers.
    let mut senc = ChunkedEncoder::new();
    let svf = senc.frame_final_chunk(b"hi").unwrap();
    assert_eq!((svf.slices(), svf.is_final(), senc.is_finished()), ([b"2\r\n".as_slice(), b"hi", b"\r\n0\r\n\r\n"], true, true));
    let mut sbe = BodyEncoder::for_response(1, 200, M::Other, None).unwrap();
    assert_eq!(
        (sbe.framing(), sbe.frame_chunk(b"a").unwrap().slices(), sbe.frame_final_chunk(b"b").unwrap().slices(), sbe.is_finished()),
        (F::Chunked, [b"1\r\n".as_slice(), b"a", b"\r\n"], [b"1\r\n".as_slice(), b"b", b"\r\n0\r\n\r\n"], true)
    );
    assert_eq!(BodyEncoder::for_response(0, 200, M::Other, None).unwrap().framing(), F::CloseDelimited);
    assert_eq!(BodyEncoder::for_request(0, None, true).map(|e| e.framing()), Err(EncodeError::InvalidFraming));
    assert_eq!(BodyEncoder::for_request_with_config(1, Some(3), false, strict).unwrap().framing(), F::ContentLength(3));
}

#[test]
fn framing_cwe444_bodyless_limits_and_bounds() {
    let (c, rc, strict, stacked, lenient) = (C::default(), C::new().with_max_body(32).with_strict_no_underscores(true), C::new(), C::new().with_allow_te_list(true), C::new().with_strict_no_underscores(false));
    let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
    let exp = (b"hello0123456789abcdef!".to_vec(), ch_w.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".to_vec());
    for win in [1usize, 3, 7, 17] {
        assert_eq!((drive_ch(ch_w, c, win).unwrap(), drive_ip(ch_w, c, win).unwrap(), drive_uni(&mut SecureBodyDecoder::new(F::Chunked, c).unwrap(), ch_w, win, false).unwrap()), (exp.clone(), exp.clone(), exp.clone()));
    }
    let abusive_150: Vec<u8> = (0..150).flat_map(|_| [b"1;".as_slice(), &[b'e'; 1024], b"\r\nX\r\n"].concat()).chain(*b"0\r\n\r\n").collect();
    assert_eq!(decode_secure_chunked_with(&abusive_150, &c, |_| {}), Err(E::MalformedChunkExtension));
    let c_ov = c.with_max_total_ext_bytes(usize::MAX).with_max_total_trailer_bytes(usize::MAX);
    assert_eq!(decode_secure_chunked_with(&abusive_150, &c_ov, |_| {}), Err(E::OverheadTooLarge));
    for &(code, cl, ch, m, expected) in &[
        (100u16, None, false, M::Other, Ok(F::NoBody)),
        (100, Some(5u64), false, M::Other, Err(E::FramingConflict)),
        (100, None, true, M::Other, Err(E::FramingConflict)),
        (100, Some(5), true, M::Other, Err(E::FramingConflict)),
        (204, None, false, M::Other, Ok(F::NoBody)),
        (204, Some(5), false, M::Other, Err(E::FramingConflict)),
        (204, None, true, M::Other, Err(E::FramingConflict)),
        (204, Some(5), true, M::Other, Err(E::FramingConflict)),
        (304, Some(5), false, M::Other, Ok(F::NoBody)),
        (304, None, true, M::Other, Err(E::FramingConflict)),
        (304, Some(5), true, M::Other, Err(E::FramingConflict)),
        (200, Some(9), false, M::Head, Ok(F::NoBody)),
        (200, Some(9), true, M::Head, Err(E::FramingConflict)),
        (200, Some(9), false, M::Connect, Err(E::FramingConflict)),
        (200, None, false, M::Connect, Ok(F::NoBody)),
        (200, Some(9), true, M::Connect, Err(E::FramingConflict)),
        (407, Some(15), false, M::Connect, Ok(F::ContentLength(15))),
        (200, None, true, M::Other, Ok(F::Chunked)),
        (200, None, false, M::Other, Ok(F::CloseDelimited)),
        (200, Some(5), true, M::Other, Err(E::FramingConflict)),
    ] {
        assert_eq!(
            (
                framing_from_secure_response(cl, ch, code, m),
                framing_from_secure_response_outcome(&mk_resp(code, cl, ch), m),
                SecureBodyDecoder::from_secure_response_outcome(&mk_resp(code, cl, ch), m, rc).map(|d| d.framing())
            ),
            (expected, expected, expected)
        );
    }
    assert_eq!(
        (
            framing_from_secure_headers([(b"Content-Length".as_slice(), b"33".as_slice())], 1, F::NoBody, &rc),
            framing_from_secure_request_headers([(b"Content-Length".as_slice(), b"33".as_slice())], 1, &rc),
            framing_from_secure_response_headers([(b"Content-Length".as_slice(), b"33".as_slice())], 1, 200, M::Other, &rc),
            framing_from_secure_response_headers([(b"Content-Length".as_slice(), b"33".as_slice())], 1, 200, M::Head, &rc),
            framing_from_secure_response_headers([(b"Content-Length".as_slice(), b"33".as_slice())], 1, 304, M::Other, &rc),
        ),
        (Err(E::BodyTooLarge), Err(E::BodyTooLarge), Err(E::BodyTooLarge), Ok(F::NoBody), Ok(F::NoBody))
    );
    let check_all_5_err = |hdrs: &[(&[u8], &[u8])], ver: u8, code: u16, method: M, cfg: C| {
        assert_eq!(
            [
                framing_from_secure_headers(hdrs.iter().copied(), ver, F::NoBody, &cfg).unwrap_err(),
                framing_from_secure_request_headers(hdrs.iter().copied(), ver, &cfg).unwrap_err(),
                framing_from_secure_response_headers(hdrs.iter().copied(), ver, code, method, &cfg).unwrap_err(),
                SecureBodyDecoder::from_request_headers(hdrs.iter().copied(), ver, cfg).unwrap_err(),
                SecureBodyDecoder::from_response_headers(hdrs.iter().copied(), ver, code, method, cfg).unwrap_err(),
            ],
            [E::FramingConflict; 5]
        );
    };
    for obf in [b"Content_Length".as_slice(), b"Transfer_Encoding", b"H_o_s_t", b"C_o_n_n_e_c_t_i_o_n", b"U_p_g_r_a_d_e", b"Http2_Settings", b"C_o_n_t_e_n_t_-_L_e_n_g_t_h"] {
        check_all_5_err(&[(obf, b"5")], 1, 200, M::Other, strict);
        check_all_5_err(&[(obf, b"5")], 1, 204, M::Other, lenient);
        check_all_5_err(&[(obf, b"5")], 1, 200, M::Head, lenient);
    }
    for bad in [
        &[(b"X_Custom".as_slice(), b"1".as_slice())][..],
        &[(b"", b"1")],
        &[(b"Bad Name", b"1")],
        &[(b"X-Val", b"abc\x00def")],
        &[(b"X-Val", b"abc\r\nInject: 1")],
        &[(b"Connection", b"keep-alive, content-length")],
        &[(b"Connection", b"transfer-encoding")],
        &[(b"Connection", b"host")],
    ] {
        check_all_5_err(bad, 1, 200, M::Other, strict);
    }
    assert_eq!(
        (
            framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Host", b"b.com")], 1, &strict),
            framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X_Custom", b"1")], 1, &lenient),
            framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Very-Long-Header_Name", b"1")], 1, &strict),
            framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Very-Long-Header_Name", b"1")], 1, &lenient),
            framing_from_secure_request_headers([(b"X-No-Host".as_slice(), b"1".as_slice())], 1, &strict),
            framing_from_secure_request_headers([(b"X-No-Host".as_slice(), b"1".as_slice())], 0, &strict),
        ),
        (Err(E::FramingConflict), Ok(F::NoBody), Err(E::FramingConflict), Ok(F::NoBody), Err(E::FramingConflict), Ok(F::NoBody))
    );
    for ok_hdrs in [
        &[(b"Host".as_slice(), b"a.com".as_slice()), (b"X.1", b"v"), (b"X-Foo.Bar", b"v"), (b"!#$%&'*+-.^`|~0123", b"v")][..],
        &[(b"Host", b"api.example.com:443"), (b"Connection", b"keep-alive")],
        &[(b"Host", b"a.com"), (b"Connection", b"close"), (b"X-Ok", b"1")],
        &[(b"Host", b"a.com"), (b"Connection", b"upgrade"), (b"X-Ok", b"1")],
        &[(b"Host", b"a.com"), (b"Connection", b"close, X-Custom")],
    ] {
        assert_eq!(framing_from_secure_request_headers(ok_hdrs.iter().copied(), 1, &strict), Ok(F::NoBody));
    }
    for bad_name in [b"a,b".as_slice(), b"X-Foo,Bar", b"X-Foo-Bar-Baz,Qux", b"X-High\x80Name", b"X-Very-Long-Bad\x80Name"] {
        assert_eq!(framing_from_secure_request_headers([(bad_name, b"1".as_slice())], 1, &strict), Err(E::FramingConflict));
    }
    assert_eq!(
        (
            framing_from_secure_request_headers([(b"Host".as_slice(), b"bad host".as_slice())], 1, &strict),
            framing_from_secure_request_headers([(b"Connection".as_slice(), b"keep-alive\x00".as_slice())], 1, &strict),
            framing_from_secure_response_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Host", b"b.com")], 1, 200, M::Other, &strict),
            framing_from_secure_response_headers([(b"Host".as_slice(), b"bad\x00val".as_slice())], 1, 200, M::Other, &strict),
            framing_from_secure_request_headers([([b'a'; 257].as_slice(), b"1".as_slice())], 1, &strict),
            framing_from_secure_request_headers([(b"X-Big".as_slice(), vec![b'v'; 65_537].as_slice())], 1, &strict),
            framing_from_secure_request_headers([(b"Transfer-Encoding".as_slice(), b"chunked".as_slice()), (b"Content-Length", b"abc")], 1, &strict),
            framing_from_secure_request_headers([(b"Transfer-Encoding".as_slice(), b"chunked".as_slice()), (b"Content-Length", b"33")], 1, &rc),
        ),
        (Err(E::FramingConflict), Err(E::FramingConflict), Ok(F::CloseDelimited), Err(E::FramingConflict), Err(E::FramingConflict), Err(E::FramingConflict), Err(E::MalformedContentLength), Err(E::BodyTooLarge))
    );
    check_all_5_err(&[], 2, 200, M::Other, strict);
    for &(hdrs, code, method, cfg, exp) in &[
        (&[][..], 100u16, M::Other, strict, Ok(F::NoBody)),
        (&[(b"Content-Length".as_slice(), b"5".as_slice())], 100, M::Other, strict, Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"chunked")], 199, M::Other, strict, Err(E::FramingConflict)),
        (&[(b"Content-Length", b"0")], 204, M::Other, strict, Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"gzip, chunked")], 204, M::Other, stacked, Err(E::FramingConflict)),
        (&[(b"Content-Length", b"10")], 304, M::Other, strict, Ok(F::NoBody)),
        (&[(b"Transfer-Encoding", b"chunked")], 304, M::Other, strict, Err(E::FramingConflict)),
        (&[(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")], 200, M::Head, strict, Err(E::FramingConflict)),
        (&[(b"Transfer-Encoding", b"gzip, chunked")], 200, M::Head, stacked, Ok(F::NoBody)),
    ] {
        assert_eq!(
            (framing_from_secure_response_headers(hdrs.iter().copied(), 1, code, method, &cfg), SecureBodyDecoder::from_response_headers(hdrs.iter().copied(), 1, code, method, cfg).map(|u| u.framing())),
            (exp, exp)
        );
    }
    let mut d = SecureBodyDecoder::from_secure_outcome(&mk_req(None, true), rc).unwrap();
    assert_eq!((framing_from_secure_outcome(&mk_req(Some(7), true)), d.step(b"0\r\nX_Bad: 1\r\n\r\n"), d.is_errored(), d.can_keep_alive()), (Err(E::FramingConflict), Err(E::TrailerUnderscore), true, false));
    assert_eq!(d.reset(F::Chunked), Ok(()));
    assert_eq!((d.is_errored(), d.drain(b"2\r\nhi\r\n0\r\nX-Ok: 1\r\n\r\nNEXT", 32), d.can_keep_alive()), (false, Ok(DrainStep::Done { consumed: 21 }), true));
    assert_eq!((d.reset(F::ContentLength(99)), d.framing(), d.is_done(), d.is_errored(), d.can_keep_alive()), (Err(E::BodyTooLarge), F::ContentLength(0), false, true, false));
    let (mut body, mut trls, sw) = (Vec::new(), Vec::new(), b"4\r\ntest\r\n0\r\n!#$%&'*+-.^`|~: \tok\x80\xff \r\nX-2: v\r\n\r\n");
    assert_eq!(decode_secure_chunked_with_trailer_cb(sw, &c, |s| body.extend_from_slice(s), |t| trls.push(t)), Ok(sw.len()));
    assert_eq!(
        (body.as_slice(), trls, decode_secure_cl(b"hello!", 5, &rc)),
        (b"test".as_slice(), vec![Trailer { name: b"!#$%&'*+-.^`|~", value: b"ok\x80\xff" }, Trailer { name: b"X-2", value: b"v" }], Ok(b"hello".as_slice()))
    );
    let (mut cl, mut cd) = (SecureClDecoder::new(5, rc).unwrap(), SecureCloseDelimitedDecoder::new(rc));
    assert_eq!((cl.step(b"ab"), cd.step(b"xyz"), cl.wire_read(), cd.wire_read()), (Ok(Step::Data { data: b"ab", consumed: 2 }), Ok(Step::Data { data: b"xyz", consumed: 3 }), 2, 3));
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
        assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}"));
    }
    assert!(core::mem::size_of::<SecureChunkedDecoder>() <= 104 && core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104 && core::mem::size_of::<SecureBodyDecoder>() < 144);
}

#[test]
fn followup_security_hardening_and_edges() {
    let (strict, lenient) = (SecureBodyConfig::new(), SecureBodyConfig::new().with_strict_no_underscores(false));

    // 1. Combined & >=32B underscore-obfuscated framing & trailer names rejected even with strict_no_underscores = false.
    let mut scratch = [0u8; 512];
    let obf_framing: &[&[u8]] = &[b"Content__Length", b"C_o_n_t_e_n_t_L_e_n_g_t_h", b"__________________Content_Length", b"T_r_a_n_s_f_e_r_-_E_n_c_o_d_i_n_g", b"H_o_s_t"];
    for &name in obf_framing {
        assert_eq!(framing_from_secure_headers([(name, b"5".as_slice())], 1, F::NoBody, &lenient), Err(E::FramingConflict));
        assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (name, b"5")], 1, &lenient), Err(E::FramingConflict));
        let wire = [b"0\r\n".as_slice(), name, b": 5\r\n\r\n"].concat();
        assert_eq!(decode_secure_chunked_with(&wire, &lenient, |_| {}), Err(E::TrailerFramingHeader));
        assert_eq!(validate_trailers(&wire[3..wire.len() - 2], &lenient), Err(E::TrailerFramingHeader));
        let mut out = SliceSink::new(&mut scratch);
        assert_eq!(encode_chunk_end_with_trailers_config([(name, b"5".as_slice())], &lenient, None, &mut out), Err(EncodeError::ForbiddenTrailer));
    }

    // 2. Connection header underscore-obfuscated framing tokens rejected in strict and lenient modes.
    for bad_conn in [b"content_length".as_slice(), b"transfer_encoding", b"h_o_s_t", b"__________________Content_Length"] {
        for cfg in [&strict, &lenient] {
            assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", bad_conn)], 1, cfg), Err(E::FramingConflict));
            assert_eq!(framing_from_secure_response_headers([(b"Connection".as_slice(), bad_conn)], 1, 200, M::Other, cfg), Err(E::FramingConflict));
        }
    }

    // 3. Underscore-obfuscated RFC 9110 §6.5.1 forbidden trailers, inbound & outbound.
    for obf in [b"R_e_t_r_y_A_f_t_e_r".as_slice(), b"__________________Location", b"C_o_n_t_e_n_t_L_o_c_a_t_i_o_n"] {
        let wire = [b"0\r\n".as_slice(), obf, b": 1\r\n\r\n"].concat();
        assert_eq!(decode_secure_chunked_with(&wire, &lenient, |_| {}), Err(E::TrailerFramingHeader));
        let mut out = SliceSink::new(&mut scratch);
        assert_eq!(encode_chunk_end_with_trailers_config([(obf, b"1".as_slice())], &lenient, None, &mut out), Err(EncodeError::ForbiddenTrailer));
    }

    // 4. Response pair-framing: reject 2xx CONNECT with CL/TE (allow without) and reject status <100 / >999.
    let empty_pairs: [(&[u8], &[u8]); 0] = [];
    assert_eq!(framing_from_secure_response_headers(empty_pairs, 1, 200, M::Connect, &strict), Ok(F::NoBody));
    for bad in [&[(b"Content-Length".as_slice(), b"0".as_slice())][..], &[(b"Transfer-Encoding", b"chunked")]] {
        assert_eq!(framing_from_secure_response_headers(bad.iter().copied(), 1, 200, M::Connect, &strict), Err(E::FramingConflict));
        assert_eq!(framing_from_secure_response_headers(bad.iter().copied(), 1, 201, M::Connect, &strict), Err(E::FramingConflict));
    }
    for bad_code in [0u16, 99, 1000] {
        assert_eq!(framing_from_secure_response_headers(empty_pairs, 1, bad_code, M::Other, &strict), Err(E::FramingConflict));
    }

    // 5. >256B secure trailer rollback on ForbiddenTrailer & SinkOverflow.
    let v280 = vec![b'z'; 280];
    let mut sbuf = SliceSink::new(&mut scratch);
    sbuf.try_extend_from_slice(b"PRE").unwrap();
    assert_eq!(encode_chunk_end_with_trailers([(b"X-Ok".as_slice(), v280.as_slice()), (b"Age", b"1")], &mut sbuf), Err(EncodeError::ForbiddenTrailer));
    assert_eq!(sbuf.as_slice(), b"PRE");
    let mut small = [0u8; 200];
    let mut ss = SliceSink::new(&mut small);
    ss.try_extend_from_slice(b"P:").unwrap();
    assert_eq!((encode_chunk_end_with_trailers([(b"X-Ok".as_slice(), v280.as_slice())], &mut ss), ss.as_slice()), (Err(EncodeError::SinkOverflow), b"P:".as_slice()));

    // 6. >=32B SIMD trailer boundaries & 33-trailer fallback (with forbidden trailer at index 32).
    let mut w33 = b"1\r\na\r\n0\r\n".to_vec();
    for i in 0..32 {
        w33.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    let mut w33_ok = w33.clone();
    w33_ok.extend_from_slice(b"X-H32: v\r\n\r\n");
    w33.extend_from_slice(b"Location: /x\r\n\r\n");
    assert_eq!(decode_secure_chunked_with(&w33_ok, &strict, |_| {}), Ok(w33_ok.len()));
    assert_eq!(decode_secure_chunked_with(&w33, &strict, |_| {}), Err(E::TrailerFramingHeader));
    let mut ip33 = w33.clone();
    assert_eq!(decode_secure_chunked_in_place(&mut ip33, &strict), Err(E::TrailerFramingHeader));

    // 7. Exact zero limits & SecureBodyEncoder deduplicated policy size.
    let z = SecureBodyConfig::new().with_max_body(0).with_max_trailers(0).with_max_trailer_line(0);
    assert_eq!((decode_secure_chunked_with(b"0\r\n\r\n", &z, |_| {}), decode_secure_chunked_with(b"1\r\na\r\n0\r\n\r\n", &z, |_| {})), (Ok(5), Err(E::BodyTooLarge)));
    assert_eq!(decode_secure_chunked_with(b"0\r\nX-A: 1\r\n\r\n", &z, |_| {}), Err(E::MalformedTrailer));
    assert!(core::mem::size_of::<SecureBodyEncoder>() <= core::mem::size_of::<SecureChunkedEncoder>() + 16);
}

#[test]
fn secure_chunked_pull_fast_path_datacrlf_terminal_and_overhead_boundaries() {
    let cfg = SecureBodyConfig::new();

    // 1. Split PS::DataCrlf boundary + inline 0\r\n\r\n across SecureChunkedDecoder and SecureBodyDecoder.
    for use_bd in [false, true] {
        let mut cd = SecureChunkedDecoder::new(cfg);
        let mut bd = SecureBodyDecoder::new(F::Chunked, cfg).unwrap();
        macro_rules! do_step {
            ($buf:expr) => {
                if use_bd {
                    bd.step($buf)
                } else {
                    cd.step($buf)
                }
            };
        }
        assert_eq!(do_step!(b"5\r\nhello"), Ok(Step::Data { data: b"hello", consumed: 8 }));
        assert_eq!(do_step!(b"\r\n5\r\nworld"), Ok(Step::Data { data: b"world", consumed: 10 }));
        assert_eq!(do_step!(b"\r\n0\r\n\r\nNEXT"), Ok(Step::End { trailers: &[], consumed: 7 }));
        assert_eq!(if use_bd { (bd.is_done(), bd.total_decoded(), bd.wire_read()) } else { (cd.is_done(), cd.total_decoded(), cd.wire_read()) }, (true, 10, 25));

        // 0 with extensions / allowed trailer / forbidden trailer must fall back to step_slow_with.
        cd.reset();
        bd.reset(F::Chunked).unwrap();
        assert_eq!(do_step!(b"0;ext=ok\r\nX-Digest: sha256\r\n\r\n"), Ok(Step::End { trailers: b"X-Digest: sha256\r\n", consumed: 30 }));
        cd.reset();
        bd.reset(F::Chunked).unwrap();
        assert_eq!(do_step!(b"0\r\nContent-Length: 5\r\n\r\n"), Err(E::TrailerFramingHeader));
        if use_bd {
            assert!(bd.is_errored());
        }
    }

    // 2. Exact OverheadTooLarge boundary (102,400) via SecureChunkedDecoder on DataCrlf + 0\r\n\r\n.
    let mut d = SecureChunkedDecoder::new(cfg);
    for _ in 0..20_478 {
        assert_eq!(d.step(b"1\r\na\r\n"), Ok(Step::Data { data: b"a", consumed: 6 }));
    }
    assert_eq!(d.step(b"1\r\na"), Ok(Step::Data { data: b"a", consumed: 4 }));
    assert_eq!(d.step(b"\r\n0\r\n\r\n"), Err(E::OverheadTooLarge));
}

#[test]
fn cycle16_wave2_secure_hardening_and_regressions() {
    let strict = SecureBodyConfig::new();

    // 1. All 41 RFC 9110 §6.5.1 forbidden trailers rejected (case-insensitive) + RFC 9530 allowed trailers accepted.
    assert_eq!(ALL_FORBIDDEN.len(), 41);
    for &name in ALL_FORBIDDEN {
        let wire = [b"0\r\n".as_slice(), name, b": v\r\n\r\n"].concat();
        assert_eq!(decode_secure_chunked_with(&wire, &strict, |_| {}), Err(E::TrailerFramingHeader), "expected forbidden: {}", core::str::from_utf8(name).unwrap());
        let lower: Vec<u8> = name.iter().map(|b| b.to_ascii_lowercase()).collect();
        let wire_lo = [b"0\r\n".as_slice(), &lower, b": v\r\n\r\n"].concat();
        assert_eq!(validate_trailers(&wire_lo[3..wire_lo.len() - 2], &strict), Err(E::TrailerFramingHeader));
    }
    for &allowed in &[b"Content-Digest".as_slice(), b"Repr-Digest", b"Cache-Status", b"X-Checksum", b"Server-Timing"] {
        let wire = [b"0\r\n".as_slice(), allowed, b": ok\r\n\r\n"].concat();
        assert_eq!(decode_secure_chunked_with(&wire, &strict, |_| {}), Ok(wire.len()));
    }

    // 2. Wide SIMD secure trailer validation across 31, 32, 33, 64, 65 trailers (including forbidden at index 64).
    for &n in &[31usize, 32, 33, 64, 65] {
        let mut wire = b"1\r\na\r\n0\r\n".to_vec();
        for i in 0..n {
            wire.extend_from_slice(format!("X-S{i}: v{i}\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        let c = strict.with_max_trailers(n * 20);
        let mut seen = 0usize;
        assert_eq!(decode_secure_chunked_with_trailer_cb(&wire, &c, |_| {}, |_| seen += 1), Ok(wire.len()));
        assert_eq!(seen, n);
    }
    let mut bad65 = b"1\r\na\r\n0\r\n".to_vec();
    for i in 0..64 {
        bad65.extend_from_slice(format!("X-S{i}: v\r\n").as_bytes());
    }
    bad65.extend_from_slice(b"Authorization: Bearer x\r\n\r\n");
    assert_eq!(decode_secure_chunked_with(&bad65, &strict.with_max_trailers(4096), |_| {}), Err(E::TrailerFramingHeader));

    // 3. Terminal error latching on SecureChunkedDecoder, SecureInPlaceChunkedDecoder, and SecureBodyDecoder + 101/2xx CONNECT keep-alive=false.
    for &(wire, expected) in &[
        (b"0\r\nHost: evil\r\n\r\n".as_slice(), E::TrailerFramingHeader),
        (b"0\r\nX_Under: 1\r\n\r\n", E::TrailerUnderscore),
        (b"0\r\nBad;Name: 1\r\n\r\n", E::TrailerMalformedName),
        (b"0\r\nX-Val: a\x01b\r\n\r\n", E::TrailerMalformedValue),
        (b"0\r\nnocolon\r\n\r\n", E::MalformedTrailer),
        (b"Z\r\n", E::MalformedChunkSize),
    ] {
        let mut sc = SecureChunkedDecoder::new(strict);
        assert_eq!(sc.step(wire), Err(expected));
        assert!(!sc.is_done());
        assert_eq!(sc.step(b"0\r\n\r\n"), Err(expected));
        assert_eq!(sc.step_with_trailers(b"0\r\n\r\n", |_| {}), Err(expected));
        assert_eq!(sc.finish_eof(), Err(expected));
        sc.reset();
        assert_eq!(sc.step(b"0\r\n\r\n"), Ok(Step::End { trailers: &[], consumed: 5 }));

        let mut sip = SecureInPlaceChunkedDecoder::new(strict);
        assert_eq!(sip.step(&mut wire.to_vec()), Err(expected));
        assert_eq!(sip.step(&mut b"0\r\n\r\n".to_vec()), Err(expected));
        assert_eq!(sip.finish_eof(), Err(expected));

        let mut sbd = SecureBodyDecoder::new(F::Chunked, strict).unwrap();
        assert_eq!(sbd.step(wire), Err(expected));
        assert_eq!(sbd.step(b"0\r\n\r\n"), Err(expected));
        assert_eq!(sbd.step_with_trailers(b"0\r\n\r\n", |_| {}), Err(expected));
        assert_eq!(sbd.finish_eof(), Err(expected));
    }
    let mut sip_term = SecureInPlaceChunkedDecoder::new(strict);
    assert_eq!(sip_term.step(&mut b"5\r\nhelloXX".to_vec()), Err(E::MissingChunkTerminator));
    assert_eq!(sip_term.step(&mut b"0\r\n\r\n".to_vec()), Err(E::MissingChunkTerminator));
    assert_eq!(sip_term.finish_eof(), Err(E::MissingChunkTerminator));

    // Premature EOF latches Incomplete terminally on SecureChunkedDecoder, SecureInPlaceChunkedDecoder, and SecureBodyDecoder.
    let (mut sc_eof, mut sip_eof, mut sbd_eof) = (SecureChunkedDecoder::new(strict), SecureInPlaceChunkedDecoder::new(strict), SecureBodyDecoder::new(F::Chunked, strict).unwrap());
    assert_eq!(sc_eof.step(b"5\r\nhel"), Ok(Step::Data { data: b"hel", consumed: 6 }));
    assert_eq!(sip_eof.step(&mut b"5\r\nhel".to_vec()), Ok(InPlaceStep::Incomplete { written: 3, consumed: 6 }));
    assert_eq!(sbd_eof.step(b"5\r\nhel"), Ok(Step::Data { data: b"hel", consumed: 6 }));
    assert_eq!((sc_eof.finish_eof(), sip_eof.finish_eof(), sbd_eof.finish_eof()), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
    assert_eq!((sc_eof.step(b"lo\r\n0\r\n\r\n"), sip_eof.step(&mut b"lo\r\n0\r\n\r\n".to_vec()), sbd_eof.step(b"lo\r\n0\r\n\r\n")), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
    assert_eq!((sc_eof.finish_eof(), sip_eof.finish_eof(), sbd_eof.finish_eof()), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));

    // O(1) obfuscated lookup: every forbidden trailer with scattered underscores is blocked; scope separation preserved.
    let lenient = C::new().with_strict_no_underscores(false);
    for &name in ALL_FORBIDDEN {
        let mut scattered = Vec::with_capacity(name.len() * 2 + 2);
        scattered.push(b'_');
        for &b in name {
            scattered.push(b);
            scattered.push(b'_');
        }
        assert_eq!(validate_trailers(&[scattered.as_slice(), b": v\r\n"].concat(), &lenient), Err(E::TrailerFramingHeader));
    }
    assert_eq!(framing_from_secure_headers([(b"C_o_o_k_i_e".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient), Ok(F::NoBody));
    assert_eq!(framing_from_secure_headers([(b"___".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient), Ok(F::NoBody));
    assert_eq!(validate_trailers(b"___: 1\r\n", &lenient), Ok(()));
    assert_eq!(validate_trailers(b"X_Very_Long_Custom_Trailer_Name_Exceeding_24_Chars: 1\r\n", &lenient), Ok(()));

    let empty_hdrs: [(&[u8], &[u8]); 0] = [];
    let d101 = SecureBodyDecoder::from_response_headers(empty_hdrs, 1, 101, M::Other, strict).unwrap();
    assert_eq!((d101.framing(), d101.can_keep_alive()), (F::NoBody, false));
    let d_conn = SecureBodyDecoder::from_response_headers(empty_hdrs, 1, 200, M::Connect, strict).unwrap();
    assert_eq!((d_conn.framing(), d_conn.can_keep_alive()), (F::NoBody, false));

    // 4. Incremental step_with_trailers on SecureChunkedDecoder and SecureBodyDecoder.
    let wire = b"3\r\nabc\r\n0\r\nContent-Digest: sha-256=:ok:\r\n\r\n";
    let mut sd = SecureBodyDecoder::new(F::Chunked, strict).unwrap();
    let (body, pos, trls) = drive_trl(&mut sd, wire, 4, |d, b, cb| d.step_with_trailers(b, cb));
    assert_eq!((pos, body.as_slice(), trls), (wire.len(), b"abc".as_slice(), vec![(b"Content-Digest".to_vec(), b"sha-256=:ok:".to_vec())]));
}

#[test]
fn unified_request_method_into_header_pair_secure_framing_and_non_chunked_trailers() {
    struct CustomHeader<'a> {
        name: &'a str,
        value: &'a [u8],
    }
    impl<'a> IntoHeaderPair<'a> for &CustomHeader<'a> {
        fn into_header_pair(self) -> (&'a [u8], &'a [u8]) {
            (self.name.as_bytes(), self.value)
        }
    }
    fn assert_same_type<T>(_: T, _: T) {}
    assert_same_type(RequestMethod::Head, marbhttp_header_secure::binary_http::RequestMethod::Head);

    let cfg = C::new();
    let custom_req = [CustomHeader { name: "Host", value: b"example.com" }, CustomHeader { name: "Content-Length", value: b"9" }];
    let pair_req = [(b"Host".as_slice(), b"example.com".as_slice()), (b"Content-Length", b"9")];
    assert_eq!(framing_from_secure_headers(&custom_req, 1, F::NoBody, &cfg), Ok(F::ContentLength(9)));
    assert_eq!(framing_from_secure_headers(pair_req, 1, F::NoBody, &cfg), Ok(F::ContentLength(9)));
    assert_eq!(framing_from_secure_request_headers(&custom_req, 1, &cfg), Ok(F::ContentLength(9)));
    assert_eq!(framing_from_secure_request_headers(pair_req, 1, &cfg), Ok(F::ContentLength(9)));
    assert_eq!(framing_from_secure_response_headers(&custom_req, 1, 200, M::Other, &cfg), Ok(F::ContentLength(9)));
    assert_eq!(framing_from_secure_response_headers(pair_req, 1, 200, M::Other, &cfg), Ok(F::ContentLength(9)));
    assert_eq!(framing_from_secure_response_headers(&custom_req, 1, 200, M::Head, &cfg), Ok(F::NoBody));

    let mut raw = [0u8; 64];
    let mut sink = SliceSink::new(&mut raw);
    for framing in [F::NoBody, F::ContentLength(0), F::CloseDelimited] {
        let mut be = SecureBodyEncoder::new(framing);
        assert_eq!(be.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], &mut sink), Err(EncodeError::InvalidFraming));
        assert_eq!(be.finish_with_allowed_trailers([(b"X-Digest".as_slice(), b"sha256".as_slice())], &[b"X-Digest"], &mut sink), Err(EncodeError::InvalidFraming));
        assert!(!be.is_finished());
        let empty_trl: [(&[u8], &[u8]); 0] = [];
        assert_eq!(be.finish_with_trailers(empty_trl, &mut sink), Ok(0));
        assert!(be.is_finished());
    }
}
#[test]
fn secure_exact_error_latching_eof_latching_and_o1_obfuscated_lookup() {
    let (strict, lenient) = (C::new(), C::new().with_strict_no_underscores(false));

    // 1. Exact secure trailer errors preserved on subsequent step(), step_with_trailers(), in-place step(), and finish_eof().
    for &(wire, expected) in &[
        (b"0\r\nHost: evil\r\n\r\n".as_slice(), E::TrailerFramingHeader),
        (b"0\r\nX_Custom: 1\r\n\r\n", E::TrailerUnderscore),
        (b"0\r\nBad;Name: 1\r\n\r\n", E::TrailerMalformedName),
        (b"0\r\nX-Ok: bad\x01val\r\n\r\n", E::TrailerMalformedValue),
        (b"0\r\nnocolon\r\n\r\n", E::MalformedTrailer),
    ] {
        let mut sc = SecureChunkedDecoder::new(strict);
        assert_eq!(sc.step(wire), Err(expected));
        assert_eq!(sc.step(b"0\r\n\r\n"), Err(expected));
        assert_eq!(sc.step_with_trailers(b"0\r\n\r\n", |_| {}), Err(expected));
        assert_eq!(sc.finish_eof(), Err(expected));

        let mut sip = SecureInPlaceChunkedDecoder::new(strict);
        assert_eq!(sip.step(&mut wire.to_vec()), Err(expected));
        assert_eq!(sip.step(&mut b"0\r\n\r\n".to_vec()), Err(expected));
        assert_eq!(sip.finish_eof(), Err(expected));

        let mut sbd = SecureBodyDecoder::new(F::Chunked, strict).unwrap();
        assert_eq!(sbd.step(wire), Err(expected));
        assert_eq!(sbd.step(b"0\r\n\r\n"), Err(expected));
        assert_eq!(sbd.step_with_trailers(b"0\r\n\r\n", |_| {}), Err(expected));
        assert_eq!(sbd.finish_eof(), Err(expected));
    }

    // 2. SecureInPlaceChunkedDecoder preserves exact chunk error (never downgraded to FramingConflict).
    let mut sip = SecureInPlaceChunkedDecoder::new(strict);
    assert_eq!(sip.step(&mut b"5\r\nhelloXX".to_vec()), Err(E::MissingChunkTerminator));
    assert_eq!(sip.step(&mut b"0\r\n\r\n".to_vec()), Err(E::MissingChunkTerminator));
    assert_eq!(sip.finish_eof(), Err(E::MissingChunkTerminator));

    // 3. Premature EOF latches Incomplete on SecureChunkedDecoder, SecureInPlaceChunkedDecoder, and SecureBodyDecoder.
    let (mut sc, mut sip, mut sbd) = (SecureChunkedDecoder::new(strict), SecureInPlaceChunkedDecoder::new(strict), SecureBodyDecoder::new(F::Chunked, strict).unwrap());
    let (_, _, _) = (sc.step(b"5\r\nhe"), sip.step(&mut b"5\r\nhe".to_vec()), sbd.step(b"5\r\nhe"));
    assert_eq!((sc.finish_eof(), sip.finish_eof(), sbd.finish_eof()), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
    assert_eq!((sc.step(b"0\r\n\r\n"), sip.step(&mut b"0\r\n\r\n".to_vec()), sbd.step(b"0\r\n\r\n")), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
    assert_eq!((sc.finish_eof(), sip.finish_eof(), sbd.finish_eof()), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));

    // 4. O(1) obfuscated lookup: every forbidden trailer with scattered underscores is blocked; scope separation preserved.
    for &name in ALL_FORBIDDEN {
        let mut scattered = Vec::with_capacity(name.len() * 2 + 2);
        scattered.push(b'_');
        for &b in name {
            scattered.push(b);
            scattered.push(b'_');
        }
        assert_eq!(validate_trailers(&[scattered.as_slice(), b": v\r\n"].concat(), &lenient), Err(E::TrailerFramingHeader));
    }
    // Non-framing forbidden trailers (e.g. Cookie) with underscores are allowed as regular headers when strict_no_underscores=false,
    // and non-connection framing headers (e.g. Upgrade) are allowed as Connection tokens when obfuscated.
    assert_eq!(framing_from_secure_headers([(b"C_o_o_k_i_e".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient), Ok(F::NoBody));
    assert_eq!(framing_from_secure_headers([(b"___".as_slice(), b"1".as_slice())], 1, F::NoBody, &lenient), Ok(F::NoBody));
    assert_eq!(validate_trailers(b"___: 1\r\n", &lenient), Ok(()));
    assert_eq!(validate_trailers(b"X_Very_Long_Custom_Trailer_Name_Exceeding_24_Chars: 1\r\n", &lenient), Ok(()));
}

#[test]
fn configurable_max_trailer_name_and_exact_max_trailer_line_crlf() {
    assert_eq!(C::new().max_trailer_name, 256);
    // 1. Configurable max_trailer_name (< 256, > 256, and 0) across inbound SWAR, SIMD >=32B, streaming, framing, and outbound encoders.
    let small_name = C::new().with_max_trailer_name(8);
    let ok8 = b"0\r\nX-Name08: 012345678901234567890123\r\n\r\n"; // >= 32B trailer block, name len == 8
    let bad9 = b"0\r\nX-Name009: 012345678901234567890123\r\n\r\n"; // >= 32B trailer block, name len == 9
    assert_eq!(decode_secure_chunked_with(ok8, &small_name, |_| {}), Ok(ok8.len()));
    assert_eq!(validate_trailers(&ok8[3..ok8.len() - 2], &small_name), Ok(()));
    assert_eq!(drive_ch(ok8, small_name, 5).unwrap().1, ok8.len());
    assert_eq!(drive_ip(ok8, small_name, 5).unwrap().1, ok8.len());
    all_err(bad9, small_name, E::TrailerMalformedName);
    assert_eq!(validate_trailers(&bad9[3..bad9.len() - 2], &small_name), Err(E::TrailerMalformedName));
    assert_eq!(SecureTrailerIter::new(&bad9[3..bad9.len() - 2], small_name).next(), Some(Err(E::TrailerMalformedName)));

    // Outbound encoders respect cfg.max_trailer_name.
    let mut enc_buf = [0u8; 512];
    assert!(encode_chunk_end_with_trailers_config([(b"X-Name08".as_slice(), b"v".as_slice())], &small_name, None, &mut SliceSink::new(&mut enc_buf)).is_ok());
    assert_eq!(encode_chunk_end_with_trailers_config([(b"X-Name009".as_slice(), b"v".as_slice())], &small_name, None, &mut SliceSink::new(&mut enc_buf)), Err(EncodeError::InvalidTrailerName));
    let mut enc = ChunkedEncoder::with_config(small_name);
    assert_eq!(enc.finish_with_trailers([(b"X-Name009".as_slice(), b"v".as_slice())], &mut SliceSink::new(&mut enc_buf)), Err(EncodeError::InvalidTrailerName));
    assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Name08", b"1")], 1, &small_name), Ok(F::NoBody));
    assert_eq!(framing_from_secure_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"X-Name009", b"1")], 1, &small_name), Err(E::FramingConflict));

    // Larger custom max_trailer_name (> 256) allows names up to configured limit and rejects +1.
    let big_name = C::new().with_max_trailer_name(300);
    let n300 = vec![b'X'; 300];
    let n301 = vec![b'X'; 301];
    let w300 = [b"0\r\n".as_slice(), &n300, b": v\r\n\r\n"].concat();
    let w301 = [b"0\r\n".as_slice(), &n301, b": v\r\n\r\n"].concat();
    assert_eq!(decode_secure_chunked_with(&w300, &big_name, |_| {}), Ok(w300.len()));
    assert_eq!(validate_trailers(&w300[3..w300.len() - 2], &big_name), Ok(()));
    assert_eq!(drive_ch(&w300, big_name, 17).unwrap().1, w300.len());
    all_err(&w301, big_name, E::TrailerMalformedName);
    assert!(encode_chunk_end_with_trailers_config([(n300.as_slice(), b"v".as_slice())], &big_name, None, &mut SliceSink::new(&mut enc_buf)).is_ok());
    assert_eq!(encode_chunk_end_with_trailers_config([(n301.as_slice(), b"v".as_slice())], &big_name, None, &mut SliceSink::new(&mut enc_buf)), Err(EncodeError::InvalidTrailerName));

    // Zero max_trailer_name rejects any 1-byte trailer name.
    let zero_name = C::new().with_max_trailer_name(0);
    all_err(b"0\r\nX: v\r\n\r\n", zero_name, E::TrailerMalformedName);
    assert_eq!(encode_chunk_end_with_trailers_config([(b"X".as_slice(), b"v".as_slice())], &zero_name, None, &mut SliceSink::new(&mut enc_buf)), Err(EncodeError::InvalidTrailerName));

    // 2. Exact max_trailer_line accounting for trailing 2 \r\n bytes (outbound + inbound SWAR + inbound SIMD >=32B + lenient LF).
    // "X-A: 123\r\n" is 3 + 2 + 3 + 2 = 10 wire bytes (8 content bytes + 2 \r\n bytes).
    let (lim10, lim9, lim8) = (C::new().with_max_trailer_line(10), C::new().with_max_trailer_line(9), C::new().with_max_trailer_line(8));
    let mut sink = SliceSink::new(&mut enc_buf);
    assert_eq!(encode_chunk_end_with_trailers_config([(b"X-A".as_slice(), b"123".as_slice())], &lim10, None, &mut sink), Ok(15));
    assert_eq!(sink.as_slice(), b"0\r\nX-A: 123\r\n\r\n");
    // Exact round-trip: encoded wire with max_trailer_line(10) decodes cleanly with max_trailer_line(10).
    assert_eq!(decode_secure_chunked_with(sink.as_slice(), &lim10, |_| {}), Ok(15));
    assert_eq!(validate_trailers(b"X-A: 123\r\n", &lim10), Ok(()));
    assert_eq!(drive_ch(sink.as_slice(), lim10, 1).unwrap().2, b"X-A: 123\r\n");
    assert_eq!(drive_ip(sink.as_slice(), lim10, 1).unwrap().2, b"X-A: 123\r\n");
    // Off-by-1 and off-by-2 (\r\n) must fail on BOTH outbound and inbound!
    for tight in [lim9, lim8] {
        assert_eq!(encode_chunk_end_with_trailers_config([(b"X-A".as_slice(), b"123".as_slice())], &tight, None, &mut SliceSink::new(&mut enc_buf)), Err(EncodeError::ForbiddenTrailer));
        let mut be = BodyEncoder::with_config(F::Chunked, tight);
        assert_eq!(be.finish_with_trailers([(b"X-A".as_slice(), b"123".as_slice())], &mut SliceSink::new(&mut enc_buf)), Err(EncodeError::ForbiddenTrailer));
        all_err(b"0\r\nX-A: 123\r\n\r\n", tight, E::MalformedTrailer);
        assert_eq!(validate_trailers(b"X-A: 123\r\n", &tight), Err(E::MalformedTrailer));
    }

    // >=32B SIMD fast path exact boundary including \r\n:
    // "X-Exact-Line: 0123456789012345678\r\n" is 33 content bytes + 2 \r\n bytes = 35 wire bytes.
    let line35_wire = b"0\r\nX-Exact-Line: 0123456789012345678\r\n\r\n";
    let mut seen_cb = 0usize;
    assert_eq!(decode_secure_chunked_with(line35_wire, &C::new().with_max_trailer_line(35), |_| {}), Ok(line35_wire.len()));
    assert_eq!(decode_secure_chunked_with_trailer_cb(line35_wire, &C::new().with_max_trailer_line(35), |_| {}, |_| seen_cb += 1), Ok(line35_wire.len()));
    assert_eq!(seen_cb, 1);
    for tight in [34usize, 33] {
        let cfg = C::new().with_max_trailer_line(tight);
        all_err(line35_wire, cfg, E::MalformedTrailer);
        assert_eq!(decode_secure_chunked_with_trailer_cb(line35_wire, &cfg, |_| {}, |_| {}), Err(E::MalformedTrailer));
    }

    // Lenient LF mode (strict_crlf = false): 1-byte \n vs 2-byte \r\n accounted accurately.
    let lf10 = C::new().with_strict_crlf(false).with_max_trailer_line(10);
    assert_eq!(validate_trailers(b"X-A: 1234\n", &lf10), Ok(())); // 9 + 1 = 10
    assert_eq!(validate_trailers(b"X-A: 1234\r\n", &lf10), Err(E::MalformedTrailer)); // 9 + 2 = 11 > 10
    assert_eq!(validate_trailers(b"X-A: 123\r\n", &lf10), Ok(())); // 8 + 2 = 10
}

#[test]
fn secure_no_duplicate_trailer_cb_and_combined_ext_budget() {
    let cfg = C::new();
    let mut wire = Vec::with_capacity(140_000);
    for _ in 0..20_475 {
        wire.extend_from_slice(b"1\r\na\r\n");
    }
    wire.extend_from_slice(b"0\r\nX-Alpha: 0123456789abcdef\r\nX-Beta: 0123456789abcdef\r\n\r\n");
    let mut seen = Vec::new();
    assert_eq!(decode_secure_chunked_with_trailer_cb(&wire, &cfg, |_| {}, |t| seen.push(t.name.to_vec())), Err(E::OverheadTooLarge));
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(seen.len(), unique.len(), "duplicate secure trailer callback fired: {seen:?}");

    // Streaming SecureBodyDecoder::step_with_trailers must also never duplicate callbacks on OverheadTooLarge.
    let (mut sdec, mut scur, mut sseen) = (SecureBodyDecoder::new(Framing::Chunked, cfg).unwrap(), 0usize, Vec::new());
    let serr = loop {
        match sdec.step_with_trailers(&wire[scur..], |t| sseen.push(t.name.to_vec())) {
            Ok(Step::Data { consumed, .. } | Step::Incomplete { consumed }) => scur += consumed,
            Ok(Step::End { .. }) => panic!("expected OverheadTooLarge"),
            Err(e) => break e,
        }
    };
    assert_eq!(serr, E::OverheadTooLarge);
    assert_eq!(sdec.step_with_trailers(b"0\r\n\r\n", |_| panic!("latched error must not invoke callback")), Err(E::OverheadTooLarge));
    let mut sunique = sseen.clone();
    sunique.sort();
    sunique.dedup();
    assert_eq!(sseen.len(), sunique.len(), "duplicate streaming secure trailer callback fired: {sseen:?}");

    // Combined pre-semicolon BWS + post-semicolon extension budget on secure decoders.
    let cfg8 = C::new().with_max_extension(8);
    let ok8 = b"5    ;1234\r\nhello\r\n0\r\n\r\n";
    assert_eq!(decode_secure_chunked_with(ok8, &cfg8, |_| {}), Ok(ok8.len()));
    assert_eq!(drive_ch(ok8, cfg8, 1).unwrap().0, b"hello");
    assert_eq!(drive_ip(ok8, cfg8, 1).unwrap().0, b"hello");
    all_err(b"5    ;12345\r\nhello\r\n0\r\n\r\n", cfg8, E::MalformedChunkExtension);
    all_err(b"5    ;a\r\nhello\r\n0\r\n\r\n", C::new().with_max_extension(4), E::MalformedChunkExtension);

    // Standalone validate_trailers & SecureTrailerIter edge cases (CTL in tail, non-alnum tchar, >16B name, forbidden).
    assert_eq!(validate_trailers(b"", &cfg), Ok(()));
    assert_eq!(validate_trailers(b"X-Very-Long-Trailer-Name-2026: ok\r\nX-Bang!Dot.Star*: ok\r\n", &cfg), Ok(()));
    assert_eq!(validate_trailers(b"X-Short: ok\r\nX-Tail-Ctl: a\x07b\r\n", &cfg), Err(E::TrailerMalformedValue));
    assert_eq!(validate_trailers(b"X-Pad-To-Force-32-Byte-Simd: 0123456789abcdef\r\nX-Bad: a\x7fb\r\n", &cfg), Err(E::TrailerMalformedValue));
    assert_eq!(validate_trailers(b"X-Ok: 1\r\nContent-Length: 5\r\n", &cfg), Err(E::TrailerFramingHeader));
    assert_eq!(validate_trailers(b"X-Ok: 1\r\nX_Under: 2\r\n", &cfg), Err(E::TrailerUnderscore));
    assert_eq!(SecureTrailerIter::new(b"X-Ok: 1\r\nX-Ctl: \x01\r\n", cfg).collect::<Result<Vec<_>, _>>(), Err(E::TrailerMalformedValue));
}

#[test]
fn cycle20_wave1_secure_budgets_o1_allowlist_size_hint_keepalive_and_resumable() {
    let def = C::new();
    assert_eq!((def.max_total_ext_bytes, def.max_total_trailer_bytes), (16 * 1024, 16 * 1024));

    // 1. Cumulative extension & trailer budgets on secure decoders, validate_trailers, and SecureTrailerIter.
    let ext_ok = b"1;abcd\r\na\r\n1;abcd\r\nb\r\n0\r\n\r\n"; // 10 ext bytes
    let ext_bad = b"1;abcd\r\na\r\n1;abcd\r\nb\r\n1;abcd\r\nc\r\n0\r\n\r\n"; // 15 ext bytes
    let cfg_ext = C::new().with_max_extension(8).with_max_total_ext_bytes(10);
    assert_eq!(decode_secure_chunked_with(ext_ok, &cfg_ext, |_| {}), Ok(ext_ok.len()));
    all_err(ext_bad, cfg_ext, E::MalformedChunkExtension);

    let trl_ok = b"0\r\nX-A: 12345\r\nX-B: 67890\r\n\r\n"; // 24 trailer wire bytes
    let trl_bad = b"0\r\nX-A: 12345\r\nX-B: 67890\r\nX-C: abcde\r\n\r\n"; // 36 trailer wire bytes
    let cfg_trl = C::new().with_max_trailer_line(32).with_max_total_trailer_bytes(24);
    assert_eq!(decode_secure_chunked_with(trl_ok, &cfg_trl, |_| {}), Ok(trl_ok.len()));
    assert_eq!(validate_trailers(&trl_ok[3..trl_ok.len() - 2], &cfg_trl), Ok(()));
    all_err(trl_bad, cfg_trl, E::MalformedTrailer);
    assert_eq!(validate_trailers(&trl_bad[3..trl_bad.len() - 2], &cfg_trl), Err(E::MalformedTrailer));
    assert_eq!(SecureTrailerIter::new(&trl_bad[3..trl_bad.len() - 2], cfg_trl).collect::<Result<Vec<_>, _>>(), Err(E::MalformedTrailer));

    // 2. O(1) TrailerAllowlist (KnownHeader bitmask + bounded custom names + MAX_CUSTOM_ALLOWLIST cap).
    let allow_names: [&[u8]; 3] = [b"ETag", b"X-Digest", b"X-Sig"];
    let allow = TrailerAllowlist::try_from_slice(&allow_names).unwrap();
    assert!(allow.contains(b"etag"));
    assert!(allow.contains(b"ETAG"));
    assert!(allow.contains(b"x-digest"));
    assert!(allow.contains(b"X-SIG"));
    assert!(!allow.contains(b"X-Other"));
    assert!(!allow.contains(b"Server"));

    // > MAX_CUSTOM_ALLOWLIST (16) custom names returns ForbiddenTrailer.
    let too_many: [&[u8]; 17] = [b"X-C01", b"X-C02", b"X-C03", b"X-C04", b"X-C05", b"X-C06", b"X-C07", b"X-C08", b"X-C09", b"X-C10", b"X-C11", b"X-C12", b"X-C13", b"X-C14", b"X-C15", b"X-C16", b"X-C17"];
    assert_eq!(TrailerAllowlist::try_from_slice(&too_many), Err(EncodeError::ForbiddenTrailer));

    // Forbidden RFC 9110 §6.5.1 trailer is still rejected even if listed in allowlist.
    let allow_forb_names: [&[u8]; 2] = [b"Content-Length", b"ETag"];
    let allow_with_forbidden = TrailerAllowlist::try_from_slice(&allow_forb_names).unwrap();
    let mut enc_buf = [0u8; 128];
    let mut enc = ChunkedEncoder::with_config(def);
    assert_eq!(enc.finish_with_allowed_trailers([(b"Content-Length".as_slice(), b"5".as_slice())], &[b"Content-Length"], &mut SliceSink::new(&mut enc_buf)), Err(EncodeError::ForbiddenTrailer));
    let forb_pair = [(b"Content-Length".as_slice(), b"5".as_slice())];
    let mut enc_forb = ChunkedEncoder::with_config(def).with_compiled_allowlist(allow_with_forbidden);
    let mut rt_forb = enc_forb.resumable_trailers(&forb_pair).unwrap();
    assert_eq!(rt_forb.step(&mut SliceSink::new(&mut enc_buf)), Err(EncodeError::ForbiddenTrailer));

    // 3. Resumable secure outbound trailers into 1B, 4B, 16B SliceSinks with allowlist & cumulative budget.
    let blocked_pair = [(b"X-Blocked".as_slice(), b"1".as_slice())];
    let mut enc_blk = BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow);
    let mut rt_blk = enc_blk.resumable_trailers(&blocked_pair).unwrap();
    assert_eq!(rt_blk.step(&mut SliceSink::new(&mut enc_buf)), Err(EncodeError::ForbiddenTrailer));

    let over_budget_pairs = [(b"ETag".as_slice(), b"12".as_slice()), (b"X-Sig".as_slice(), b"ab".as_slice()), (b"X-Digest".as_slice(), b"xyz".as_slice())];
    let mut enc_over = BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow);
    let mut rt_over = enc_over.resumable_trailers(&over_budget_pairs).unwrap();
    assert_eq!(rt_over.step(&mut SliceSink::new(&mut enc_buf)), Err(EncodeError::ForbiddenTrailer));

    let ok_pairs = [(b"ETag".as_slice(), b"12".as_slice()), (b"X-Sig".as_slice(), b"ab".as_slice())];
    for sink_cap in [1usize, 4, 16] {
        let mut senc = BodyEncoder::with_config(F::Chunked, cfg_trl).with_compiled_allowlist(allow);
        let mut wire = Vec::new();
        let mut cb = [0u8; 32];
        let mut cs = SliceSink::new(&mut cb);
        senc.write(b"hi", &mut cs).unwrap();
        wire.extend_from_slice(cs.as_slice());

        let mut rt = senc.resumable_trailers(&ok_pairs).unwrap();
        let mut scratch = vec![0u8; sink_cap];
        while !rt.is_finished() {
            let mut s = SliceSink::new(&mut scratch);
            let w = rt.step(&mut s).unwrap();
            assert!(w > 0);
            wire.extend_from_slice(s.as_slice());
        }
        assert!(senc.is_finished());
        assert_eq!(senc.size_hint().exact(), Some(0));
        assert_eq!(wire, b"2\r\nhi\r\n0\r\nETag: 12\r\nX-Sig: ab\r\n\r\n");
        let mut got = Vec::new();
        assert_eq!(decode_secure_chunked_with_trailer_cb(&wire, &cfg_trl, |_| {}, |t| got.push((t.name.to_vec(), t.value.to_vec()))), Ok(wire.len()));
        assert_eq!(got, vec![(b"ETag".to_vec(), b"12".to_vec()), (b"X-Sig".to_vec(), b"ab".to_vec())]);
    }

    // 4. SizeHint & authoritative can_keep_alive on SecureBodyDecoder.
    let s1 = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", b"close")], 1, def).unwrap();
    assert!(!s1.can_keep_alive());
    assert_eq!(s1.size_hint().exact(), Some(0));
    let s2 = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice()), (b"Connection", b"keep-alive")], 0, def).unwrap();
    assert!(s2.can_keep_alive());
    let s3 = SecureBodyDecoder::from_request_headers([(b"Host".as_slice(), b"a.com".as_slice())], 0, def).unwrap();
    assert!(!s3.can_keep_alive());
    let s4 = SecureBodyDecoder::from_response_headers([(b"Connection".as_slice(), b"close".as_slice())], 1, 204, M::Other, def).unwrap();
    assert!(!s4.can_keep_alive());
    let s5 = SecureBodyDecoder::from_response_headers([(b"Connection".as_slice(), b"keep-alive".as_slice())], 0, 204, M::Other, def).unwrap();
    assert!(s5.can_keep_alive());
}
