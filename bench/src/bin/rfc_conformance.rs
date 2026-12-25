use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;

use bench::loopback::{h1_exchange, h2c_client_roundtrip, read_h2_frame, serve_h1_conn, serve_h2_conn};
use bench::{die_arg, items, parse_json_value, split_flag, take_flag_val, DiffReport, JVal};
use marbhttp_body::{decode_chunked_with_trailers, BodyConfig};
use marbhttp_body_secure::{decode_secure_chunked_with_trailers, SecureBodyConfig};
use marbhttp_h2::{
    encode_frame, huffman_decode, huffman_encode, parse_frame, validate_h2_request, validate_h2_response, validate_h2_trailers, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Event,
    HeaderBlockScratch, HpackDecoder, HpackEncoder, StreamPriority, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
};
use marbhttp_h3::{
    decode_capsule, decode_varint, decode_varint_minimal, encode_capsule, encode_h3_frame, encode_varint, parse_h3_frame, validate_h3_request, validate_h3_response, validate_h3_trailers, Capsule, H3Config, H3Connection,
    H3Frame, H3Priority, QpackDecodeStatus, QpackDecoder, QpackEncoder, QpackScratch,
};
use marbhttp_header::cond::{if_match, if_none_match, parse_cache_control, parse_etag, parse_http_date};
use marbhttp_header::lazy;
use marbhttp_header::media::{parse_accept_encoding, parse_media_type, AcceptEncoding};
use marbhttp_header::range::{parse_byte_ranges_into, parse_content_range, parse_if_range, resolve_byte_ranges, ByteRangeSpec, ContentRange, IfRange, ResolvedByteRange};
use marbhttp_header::span::{self, Request as SpanReq, Response as SpanResp, SecureConfig, SecureResponseStatus, SecureStatus};
use marbhttp_header::uri::{parse_authority_bytes, parse_target_bytes, parse_target_with_browser, TargetForm};
use marbhttp_header_secure::cookie::{parse_cookies, parse_set_cookie, SameSite};
use marbhttp_header_secure::{sfv, Span};

items! {
    type HeaderList<'a> = &'a [(&'a [u8], &'a [u8])];
    type PrioCase<'a> = (&'a str, &'a [u8], Option<(u8, bool)>);

    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    struct ConformanceReport { passed: usize, failed: usize, skipped: usize }
    impl ConformanceReport {
        fn check(&mut self, suite: &str, name: &str, cond: bool, detail: &str) {
            if cond { self.passed += 1; } else { self.failed += 1; eprintln!("[FAIL] {suite}::{name}: {detail}"); }
        }
        fn check_all(&mut self, suite: &str, cases: &[(&str, bool, &str)]) { cases.iter().for_each(|&(n, c, d)| self.check(suite, n, c, d)); }
        fn skip(&mut self, suite: &str, name: &str, detail: &str, strict: bool) {
            if strict { self.check(suite, name, false, detail); } else { self.skipped += 1; eprintln!("[SKIP] {suite}::{name}: {detail}"); }
        }
    }
    impl DiffReport for ConformanceReport { fn has_failures(&self) -> bool { self.failed > 0 } }

    fn h1_req_ok(raw: &[u8]) -> bool { matches!(span::parse_request_secure_default(raw, &mut SpanReq::default()), Ok(SecureStatus::Complete(_))) }
    fn h1_resp_ok(raw: &[u8]) -> bool { matches!(span::parse_response_secure_default(raw, &mut SpanResp::default()), Ok(SecureResponseStatus::Complete(_))) }
    fn h2_dec(pairs: HeaderList<'_>, sc: &mut HeaderBlockScratch) -> bool { let mut blk = Vec::new(); HpackEncoder::new(0).encode_into(pairs, &mut blk); HpackDecoder::default().decode_into(&blk, sc, 65_536).is_ok() }
    fn h3_dec(pairs: HeaderList<'_>, sc: &mut QpackScratch) -> bool { let mut blk = Vec::new(); QpackEncoder::new(0, false).encode_field_section(pairs, &mut blk, None); QpackDecoder::new(0, 0).decode_field_section(&blk, sc, 65_536).is_ok() }
    fn get_req_with<'a>(extra: (&'a [u8], &'a [u8])) -> [(&'a [u8], &'a [u8]); 4] { [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), extra] }

    fn run_rfc9110_9111_9112_h1spec(r: &mut ConformanceReport) {
        let (s, bcfg, scfg, mut out) = ("rfc9110_9111_9112", BodyConfig::default(), SecureBodyConfig::default(), Vec::new());
        r.check_all(s, &[
            ("valid_get_11", h1_req_ok(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"), "valid GET rejected"),
            ("valid_resp_200", h1_resp_ok(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), "valid 200 rejected"),
            ("obs_fold_resp", !h1_resp_ok(b"HTTP/1.1 200 OK\r\nX-A: 1\r\n 2\r\n\r\n"), "obs-fold response must be rejected"),
        ]);
        let folded = b"GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n";
        r.check(s, "lazy_detects_obs_fold", lazy::parse_head(folded).is_ok_and(|(head, _)| lazy::has_folded_line(folded, &head)), "lazy must parse and detect folded line");
        let bad_reqs: &[(&str, &[u8])] = &[
            ("obs_fold_sp", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n 2\r\n\r\n"), ("obs_fold_htab", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n\t2\r\n\r\n"),
            ("obs_fold_cl", b"POST / HTTP/1.1\r\nHost: example.com\r\n Content-Length: 5\r\n\r\n"), ("bare_lf_req_line", b"GET / HTTP/1.1\nHost: example.com\r\n\r\n"),
            ("bare_lf_headers", b"GET / HTTP/1.1\r\nHost: example.com\n\n"), ("bare_cr_req_line", b"GET / HTTP/1.1\rHost: example.com\r\n\r\n"),
            ("bare_cr_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: foo\rbar\r\n\r\n"), ("nul_in_name", b"GET / HTTP/1.1\r\nHo\x00st: example.com\r\n\r\n"),
            ("nul_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: a\x00b\r\n\r\n"), ("space_before_colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A : 1\r\n\r\n"),
            ("tab_before_colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A\t: 1\r\n\r\n"), ("cl_and_te", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"),
            ("te_and_cl", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"), ("dup_cl_conflict", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"),
            ("dup_te_chunked", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"), ("te_nonfinal_chunked", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"),
            ("cl_plus_sign", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n"), ("cl_minus_sign", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -5\r\n\r\n"),
            ("dup_host", b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n"), ("missing_host_11", b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"),
        ];
        bad_reqs.iter().for_each(|&(n, b)| r.check(s, n, !h1_req_ok(b), "malformed/ambiguous request must be rejected"));
        let ok_ext = decode_chunked_with_trailers(b"5;ext=1;q=\"a\\\"b\"\r\nhello\r\n0\r\n\r\n", &bcfg, |c| out.extend_from_slice(c));
        r.check(s, "chunk_ext_valid", ok_ext.is_ok() && out == b"hello", "valid chunk-ext failed");
        let bad_chunks: &[(&str, &[u8])] = &[
            ("chunk_overflow_17hex", b"10000000000000000\r\n\r\n"), ("chunk_u64_max", b"ffffffffffffffff\r\n\r\n"), ("chunk_ext_unterminated_quote", b"4;a=\"unterminated\r\nWiki\r\n0\r\n\r\n"),
            ("chunk_ext_ctl_in_quote", b"4;a=\"\x00\"\r\nWiki\r\n0\r\n\r\n"), ("chunk_bare_lf", b"5\nhello\n0\n\n"), ("chunk_plus_size", b"+5\r\nhello\r\n0\r\n\r\n"),
            ("chunk_forbidden_trailer_cl", b"0\r\nContent-Length: 5\r\n\r\n"), ("chunk_forbidden_trailer_te", b"0\r\nTransfer-Encoding: chunked\r\n\r\n"), ("chunk_forbidden_trailer_host", b"0\r\nHost: evil.com\r\n\r\n"),
        ];
        bad_chunks.iter().for_each(|&(n, b)| r.check(s, n, decode_secure_chunked_with_trailers(b, &scfg, |_| {}).is_err(), "malformed/forbidden chunk must be rejected"));
        let cc = parse_cache_control(b"public, max-age=3600, s-maxage=60, stale-while-revalidate=30, immutable, must-revalidate").ok();
        let (mut specs, mut resolved) = ([ByteRangeSpec::From(0); 8], [ResolvedByteRange { start: 0, end: 0 }; 8]);
        let (strong, weak) = (parse_etag(b"\"v1\"").ok(), parse_etag(b"W/\"v1\"").ok());
        r.check_all(s, &[
            ("cc_valid_directives", cc.is_some_and(|c| c.public() && c.immutable() && c.must_revalidate() && c.max_age == Some(3600) && c.s_maxage == Some(60) && c.stale_while_revalidate == Some(30)), "Cache-Control failed"),
            ("cc_quoted_private", parse_cache_control(b"private=\"Set-Cookie, Authorization\", no-store").is_ok(), "quoted Cache-Control failed"),
            ("cc_invalid_neg_age_ignored", parse_cache_control(b"max-age=-1").is_ok_and(|c| c.max_age.is_none()), "negative max-age must be ignored"),
            ("cc_invalid_alpha_age_ignored", parse_cache_control(b"max-age=abc").is_ok_and(|c| c.max_age.is_none()), "alpha max-age must be ignored"),
            ("cc_empty_value_rejected", parse_cache_control(b"max-age=").is_err(), "empty directive value must fail"),
            ("range_valid_multi", parse_byte_ranges_into(b"bytes=0-499, 500-999, -200, 9000-", &mut specs) == Ok(4), "valid multi-range failed"),
            ("range_invalid_rev", parse_byte_ranges_into(b"bytes=10-5", &mut specs).is_err(), "reversed range must fail"),
            ("range_zero_suffix_unsat", parse_byte_ranges_into(b"bytes=-0", &mut specs) == Ok(1) && specs[0] == ByteRangeSpec::Suffix(0) && resolve_byte_ranges(&specs[..1], 1000, &mut resolved) == Ok(0), "bytes=-0 unsat"),
            ("range_invalid_overflow", parse_byte_ranges_into(b"bytes=18446744073709551616-0", &mut specs).is_err(), "overflow range must fail"),
            ("content_range_valid", parse_content_range(b"bytes 0-499/1234") == Ok(ContentRange::Bytes { start: 0, end: 499, complete_len: Some(1234) }), "Content-Range failed"),
            ("content_range_unsat", parse_content_range(b"bytes */1234") == Ok(ContentRange::Unsatisfied { complete_len: 1234 }), "unsat Content-Range failed"),
            ("content_range_bad_bounds", parse_content_range(b"bytes 500-400/1234").is_err(), "inverted Content-Range must fail"),
            ("if_range_strong_etag", matches!(parse_if_range(b"\"abc\""), Ok(IfRange::EntityTag(b"\"abc\""))), "strong If-Range failed"),
            ("if_range_weak_etag_rejected", parse_if_range(b"W/\"abc\"").is_err(), "weak If-Range must fail"),
            ("if_range_http_date", matches!(parse_if_range(b"Wed, 21 Oct 2015 07:28:00 GMT"), Ok(IfRange::HttpDate(_))), "date If-Range failed"),
            ("etag_strong_weak_semantics", strong.is_some_and(|st| weak.is_some_and(|wk| st.weak_eq(&wk) && !st.strong_eq(&wk) && st.strong_eq(&st) && !wk.strong_eq(&wk))), "ETag semantics"),
            ("if_match_rejects_weak", strong.is_some_and(|st| if_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-Match weak"),
            ("if_none_match_uses_weak", strong.is_some_and(|st| if_none_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-None-Match weak"),
            ("http_date_leap_valid", parse_http_date(b"Thu, 29 Feb 2024 12:00:00 GMT").is_ok(), "leap day 2024 failed"),
            ("http_date_nonleap_invalid", parse_http_date(b"Wed, 29 Feb 2023 12:00:00 GMT").is_err(), "non-leap day accepted"),
            ("chunk_cum_ext_budget", decode_secure_chunked_with_trailers(b"1;a=1234\r\na\r\n1;b=5678\r\nb\r\n0\r\n\r\n", &scfg.with_max_total_ext_bytes(8), |_| {}).is_err(), "cumulative ext budget must reject"),
            ("chunk_cum_trl_budget", decode_secure_chunked_with_trailers(b"0\r\nX-A: 12345\r\nX-B: 67890\r\n\r\n", &scfg.with_max_total_trailer_bytes(16), |_| {}).is_err(), "cumulative trailer budget must reject"),
            ("cookie_valid_list", parse_cookies(b"a=1; b=\"2\"").collect::<Result<Vec<_>, _>>() == Ok(vec![(&b"a"[..], &b"1"[..]), (b"b", b"\"2\"")]), "valid Cookie header failed"),
            ("set_cookie_attrs", parse_set_cookie(b"sid=abc; Path=/; HttpOnly; Secure; Max-Age=60; SameSite=Strict").is_ok_and(|c| c.name == b"sid" && c.http_only && c.secure && c.max_age == Some(60) && c.same_site == Some(SameSite::Strict)), "valid Set-Cookie failed"),
            ("set_cookie_bad_ctl", parse_set_cookie(b"sid=abc\r\nX-Evil: 1").is_err(), "Set-Cookie CRLF must fail"),
            ("accept_encoding_q0", parse_accept_encoding(b"zstd, br;q=0.9, gzip;q=0").is_ok_and(|a| a.zstd() && a.br() && !a.gzip() && a.is_rejected(AcceptEncoding::GZIP)), "Accept-Encoding q=0 failed"),
            ("media_type_params", parse_media_type(b"multipart/form-data; boundary=\"--abc;1\"; charset=utf-8").is_ok_and(|m| m.is_type(b"multipart", b"form-data") && m.boundary() == Some(b"--abc;1".as_slice()) && m.charset() == Some(b"utf-8".as_slice())), "MediaType params failed"),
        ]);
    }

    fn run_rfc9113_h2spec_hpack(r: &mut ConformanceReport) {
        let (s, sec_cfg, mut dec, mut hdec, mut sc) = ("rfc9113_h2spec_hpack", SecureConfig::new(), HpackDecoder::default(), HpackDecoder::default(), HeaderBlockScratch::new());
        let c21: &[u8] = b"\x40\x0acustom-key\x0dcustom-header";
        let c41: &[u8] = &[0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        let c42: &[u8] = &[0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        r.check(s, "hpack_rfc7541_c2_1", dec.decode_into(c21, &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == [(&b"custom-key"[..], &b"custom-header"[..])], "C.2.1 failed");
        r.check(s, "hpack_rfc7541_c4_1_huffman", hdec.decode_into(c41, &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == [(&b":method"[..], &b"GET"[..]), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com")], "C.4.1 failed");
        r.check(s, "hpack_rfc7541_c4_2_dyn_huffman", hdec.decode_into(c42, &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == [(&b":method"[..], &b"GET"[..]), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com"), (b"cache-control", b"no-cache")], "C.4.2 failed");
        let (mut hbuf, mut hout, sample) = (Vec::new(), Vec::new(), b"Mozilla/5.0 (X11; Linux x86_64) marbhttp-conformance/1.0\t\x7e");
        huffman_encode(sample, &mut hbuf);
        r.check(s, "huffman_roundtrip", huffman_decode(&hbuf, &mut hout, 256).is_ok() && hout == sample, "Huffman RT failed");
        for &(n, raw) in &[("huffman_bad_padding_zeros", &[0x00u8][..]), ("huffman_overlong_padding_8bits", &[0xff]), ("huffman_eos_symbol", &[0xff, 0xff, 0xff, 0xff])] {
            hout.clear(); r.check(s, n, huffman_decode(raw, &mut hout, 64).is_err(), "bad Huffman must fail");
        }
        for &(n, b) in &[("hpack_index_zero", &[0x80u8][..]), ("hpack_oob_dyn_index", &[0xbe]), ("hpack_overlong_int", &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]), ("hpack_tsu_after_header", &[0x82, 0x20]), ("hpack_tsu_exceeds_max", &[0x3f, 0xe2, 0x1f])] {
            r.check(s, n, HpackDecoder::default().decode_into(b, &mut sc, 65_536).is_err(), "malformed HPACK must fail");
        }
        for &(n, extra) in &[("h2_uppercase_name", (&b"Host"[..], &b"a.com"[..])), ("h2_forbidden_connection", (b"connection", b"keep-alive")), ("h2_forbidden_te_chunked", (b"transfer-encoding", b"chunked")), ("h2_forbidden_upgrade", (b"upgrade", b"h2c")), ("h2_invalid_te_gzip", (b"te", b"gzip")), ("h2_crlf_in_value", (b"x-a", b"v\r\nX-Evil: 1")), ("h2_nul_in_value", (b"x-a", b"v\x00x"))] {
            r.check(s, n, h2_dec(&get_req_with(extra), &mut sc) && validate_h2_request(&sc, &sec_cfg).is_err(), "invalid H2 req must fail");
        }
        let custom_bad: &[(&str, HeaderList<'_>)] = &[
            ("h2_pseudo_after_regular", &[(b":method", b"GET"), (b"x-a", b"1"), (b":scheme", b"https"), (b":path", b"/")]),
            ("h2_dup_method", &[(b":method", b"GET"), (b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/")]),
            ("h2_missing_path", &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com")]),
            ("h2_connect_with_path", &[(b":method", b"CONNECT"), (b":authority", b"a.com:443"), (b":path", b"/")]),
        ];
        custom_bad.iter().for_each(|&(n, hs)| r.check(s, n, h2_dec(hs, &mut sc) && validate_h2_request(&sc, &sec_cfg).is_err(), "invalid H2 req must fail"));
        r.check_all(s, &[
            ("h2_valid_te_trailers", h2_dec(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"te", b"trailers")], &mut sc) && validate_h2_request(&sc, &sec_cfg).is_ok(), "te: trailers rejected"),
            ("h2_valid_resp", h2_dec(&[(b":status", b"200"), (b"content-length", b"0")], &mut sc) && validate_h2_response(&sc, &sec_cfg).is_ok(), "valid H2 resp rejected"),
            ("h2_trailer_with_pseudo_rejected", h2_dec(&[(b":status", b"200"), (b"x-sig", b"abc")], &mut sc) && validate_h2_trailers(&sc, &sec_cfg).is_err(), "pseudo in trailer must fail"),
        ]);
        let bad_frames: &[(&str, &[u8])] = &[
            ("h2_frame_oversize", &[0, 0x40, 1, 0, 0, 0, 0, 0, 1]), ("h2_data_stream_zero", &[0, 0, 1, 0, 0, 0, 0, 0, 0, b'a']), ("h2_bad_padding", &[0, 0, 2, 0, 8, 0, 0, 0, 1, 2, 0]),
            ("h2_settings_nonzero_stream", &[0, 0, 0, 4, 0, 0, 0, 0, 1]), ("h2_settings_bad_len", &[0, 0, 5, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ("h2_ping_bad_len", &[0, 0, 7, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7]), ("h2_window_update_zero", &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ];
        bad_frames.iter().for_each(|&(n, b)| r.check(s, n, parse_frame(b, MIN_MAX_FRAME_SIZE).is_err(), "malformed H2 frame must fail"));
        let (mut conn, mut wire, mut fh) = (H2Connection::new(H2Config::new()), Vec::new(), [0u8; 9]);
        let _ = (conn.feed_preface(CLIENT_PREFACE), encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire), conn.feed_frame(&wire));
        wire.clear(); let _ = FrameHeader { length: 1, frame_type: FrameType::Headers, flags: 0, stream_id: 1 }.encode(&mut fh); wire.extend_from_slice(&fh); wire.push(0x82); let _ = conn.feed_frame(&wire);
        wire.clear(); let _ = encode_frame(&Frame::Ping { ack: false, opaque_data: [0; 8] }, &mut wire);
        r.check(s, "h2_continuation_interleave_ping", conn.feed_frame(&wire).is_err(), "PING during CONTINUATION must fail");
        let (mut srv, mut cli, mut c2s) = (H2Connection::new(H2Config::new()), H2Connection::new_client(H2Config::new()), Vec::new());
        let _ = (cli.write_client_preface(&mut c2s), cli.send_local_settings(&mut c2s));
        let s1 = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/m")], false, &mut c2s).unwrap();
        let _ = (cli.send_data(s1, b"chunk1", false, &mut c2s), cli.send_trailers(s1, &[(b"x-digest", b"ok")], &mut c2s));
        let (mut pos, mut flags) = (srv.feed_preface(&c2s).unwrap(), [false; 3]);
        while pos < c2s.len() {
            let (ev, n) = srv.feed_frame(&c2s[pos..]).unwrap(); pos += n;
            match ev { H2Event::RequestHeaders { stream_id, .. } if stream_id == s1 => flags[0] = true, H2Event::Data { stream_id, data, .. } if stream_id == s1 && data == b"chunk1" => flags[1] = true, H2Event::Trailers { stream_id, .. } if stream_id == s1 => flags[2] = true, _ => {} }
        }
        r.check(s, "h2_stateful_headers_data_trailers", flags == [true; 3], "stateful H2 HEADERS+DATA+trailers failed");
        let mut bad = Vec::new(); let _ = encode_frame(&Frame::Data { stream_id: s1, end_stream: true, data: b"late", pad_len: 0 }, &mut bad);
        r.check(s, "h2_stateful_data_after_end_stream_rejected", srv.feed_frame(&bad).is_err(), "DATA after END_STREAM must fail");
    }

    fn run_rfc9114_h3spec_qpack(r: &mut ConformanceReport) {
        let (s, sec_cfg) = ("rfc9114_h3spec_qpack", SecureConfig::new());
        for &(val, exp) in &[(0u64, 1usize), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), ((1u64 << 62) - 1, 8)] {
            let mut b = [0u8; 8]; let el = encode_varint(val, &mut b).ok();
            r.check(s, "quic_varint_boundary", el == Some(exp) && el.and_then(|n| decode_varint(&b[..n]).ok()) == Some((val, exp)) && el.and_then(|n| decode_varint_minimal(&b[..n]).ok()) == Some((val, exp)), "varint boundary failed");
        }
        for &(n, ft) in &[("h3_reserved_h2_priority", 0x02u8), ("h3_reserved_h2_ping", 0x06), ("h3_reserved_h2_window_update", 0x08), ("h3_reserved_h2_continuation", 0x09)] {
            r.check(s, n, parse_h3_frame(&[ft, 0x00], 65_536).is_err(), "reserved H2 frame must fail on H3");
        }
        let (mut h3_srv, mut sw, mut dw, mut gw) = (H3Connection::new_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new());
        let _ = (encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut sw), encode_h3_frame(&H3Frame::Data { payload: b"hi" }, &mut dw), encode_h3_frame(&H3Frame::GoAway { id: 0 }, &mut gw));
        let (mut es, mut fb, mut qdec, mut qsc) = (Vec::new(), Vec::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
        QpackEncoder::new(4096, true).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/qpack"), (b"x-custom", b"value-123")], &mut fb, Some(&mut es));
        r.check_all(s, &[
            ("quic_varint_non_minimal_2b", decode_varint(&[0x40, 0x00]) == Ok((0, 2)) && decode_varint_minimal(&[0x40, 0x00]).is_err(), "non-min 2B varint"),
            ("quic_varint_non_minimal_4b", decode_varint(&[0x80, 0x00, 0x00, 0x3f]) == Ok((63, 4)) && decode_varint_minimal(&[0x80, 0x00, 0x00, 0x3f]).is_err(), "non-min 4B varint"),
            ("quic_varint_truncated", decode_varint(&[0x40]).is_err() && decode_varint(&[0x80, 0x01]).is_err(), "truncated varint"),
            ("h3_ctrl_first_settings_ok", h3_srv.feed_control_frame(&sw).is_ok(), "initial SETTINGS failed"),
            ("h3_ctrl_dup_settings_rejected", h3_srv.feed_control_frame(&sw).is_err(), "dup SETTINGS must fail"),
            ("h3_ctrl_data_rejected", h3_srv.feed_control_frame(&dw).is_err(), "DATA on ctrl must fail"),
            ("h3_req_settings_rejected", H3Connection::new_established(H3Config::new()).feed_request_frame(0, &sw, false).is_err(), "SETTINGS on req must fail"),
            ("qpack_dyn_huffman_rt", qdec.feed_encoder_stream(&es).is_ok() && qdec.decode_field_section(&fb, &mut qsc, 65_536).is_ok() && validate_h3_request(&qsc, &sec_cfg).is_ok(), "QPACK dyn RT failed"),
            ("qpack_ric_exceeds_insert_count", QpackDecoder::new(4096, 0).decode_field_section(&[0x02, 0x00, 0x80], &mut qsc, 65_536).is_err(), "RIC > IC must fail"),
            ("qpack_capacity_exceeds_max", QpackDecoder::new(64, 0).feed_encoder_stream(&[0x3f, 0xe1, 0x1f]).is_err(), "cap > max must fail"),
            ("qpack_static_index_oob", QpackDecoder::new(4096, 0).decode_field_section(&[0x00, 0x00, 0xff, 0x40], &mut qsc, 65_536).is_err(), "OOB static idx"),
            ("qpack_dup_empty_table", QpackDecoder::new(4096, 0).feed_encoder_stream(&[0x00]).is_err(), "dup empty table"),
        ]);
        for &(n, extra) in &[("h3_forbidden_connection", (&b"connection"[..], &b"close"[..])), ("h3_forbidden_te_chunked", (b"transfer-encoding", b"chunked")), ("h3_uppercase_hdr", (b"X-Upper", b"1")), ("h3_crlf_injection", (b"x-a", b"ok\r\nX-Smug: 1"))] {
            r.check(s, n, h3_dec(&get_req_with(extra), &mut qsc) && validate_h3_request(&qsc, &sec_cfg).is_err(), "invalid H3 req must fail");
        }
        r.check(s, "h3_valid_resp", h3_dec(&[(b":status", b"200")], &mut qsc) && validate_h3_response(&qsc, &sec_cfg).is_ok(), "valid H3 resp rejected");
        r.check(s, "h3_resp_not_trailer", validate_h3_trailers(&qsc, &sec_cfg).is_err(), "H3 resp as trailer");
        let (mut h3_m, mut h3_wire, mut h3_hb, mut h3_tb) = (H3Connection::new_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new());
        QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/h3")], &mut h3_hb, None);
        QpackEncoder::new(0, false).encode_field_section(&[(b"x-digest", b"ok")], &mut h3_tb, None);
        let _ = (encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_hb }, &mut h3_wire), encode_h3_frame(&H3Frame::Data { payload: b"body3" }, &mut h3_wire), encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_tb }, &mut h3_wire));
        let (ev1, n1) = h3_m.feed_request_frame(0, &h3_wire, false).unwrap();
        let (ev2, n2) = h3_m.feed_request_frame(0, &h3_wire[n1..], false).unwrap();
        let (ev3, n3) = h3_m.feed_request_frame(0, &h3_wire[n1 + n2..], true).unwrap();
        r.check(s, "h3_stateful_headers_data_trailers", n1 + n2 + n3 == h3_wire.len() && matches!(ev1, marbhttp_h3::H3Event::RequestHeaders { .. }) && matches!(ev2, marbhttp_h3::H3Event::Data { data, .. } if data == b"body3") && matches!(ev3, marbhttp_h3::H3Event::Trailers { .. }), "stateful H3 failed");
        r.check(s, "h3_stateful_ctrl_goaway_ok", h3_srv.feed_control_frame(&gw).is_ok(), "GOAWAY on H3 ctrl failed");
        let (mut cap_w, mut bdec, mut bsc) = (Vec::new(), QpackDecoder::new(4096, 4), QpackScratch::new());
        let c1 = Capsule::Datagram { payload: b"dgram-payload" };
        let c2 = Capsule::Unknown { capsule_type: 0x21, value: b"ext" };
        let cap_ok = encode_capsule(&c1, &mut cap_w).is_ok() && encode_capsule(&c2, &mut cap_w).is_ok()
            && matches!(decode_capsule(&cap_w, 65_536), Ok((c, n1)) if c == c1 && matches!(decode_capsule(&cap_w[n1..], 65_536), Ok((u, n2)) if u == c2 && n1 + n2 == cap_w.len()));
        let qpack_blk_ok = matches!(bdec.decode_field_section_or_block(4, &fb, &mut bsc, 65_536), Ok(QpackDecodeStatus::Blocked { .. }))
            && bdec.feed_encoder_stream(&es).is_ok()
            && matches!(bdec.pop_unblocked(&mut bsc), Some(Ok((4, _))))
            && validate_h3_request(&bsc, &sec_cfg).is_ok();
        r.check_all(s, &[("h3_rfc9297_capsule_rt", cap_ok, "RFC 9297 Capsule RT failed"), ("qpack_nonzero_blocked_unblock", qpack_blk_ok, "QPACK blocked stream unblock failed")]);
    }

    fn run_rfc3986_uri_authority(r: &mut ConformanceReport) {
        let s = "rfc3986_uri";
        for &(n, u, f) in &[("form_origin", &b"/v1/items?a=1&b=2"[..], TargetForm::Origin), ("form_absolute", b"https://api.example.com:8443/v1?x=1", TargetForm::Absolute), ("form_authority", b"example.com:443", TargetForm::Authority), ("form_asterisk", b"*", TargetForm::Asterisk)] {
            r.check(s, n, parse_target_bytes(u).is_ok_and(|t| t.form() == f), "target form failed");
        }
        r.check(s, "ipv6_loopback_port", parse_authority_bytes(b"[::1]:8080").is_ok_and(|a| a.port == Some(8080) && a.host_unbracketed(b"[::1]:8080") == b"::1"), "IPv6 authority failed");
        r.check(s, "ipv6_full_port", parse_authority_bytes(b"[2001:db8::1]:443").is_ok_and(|a| a.port == Some(443)), "IPv6 2001:db8::1 failed");
        for &(n, a) in &[("ipv6_unclosed_bracket", &b"[::1"[..]), ("port_overflow_65536", b"example.com:65536"), ("port_non_digit", b"example.com:80a"), ("authority_space_rejected", b"bad host:80")] {
            r.check(s, n, parse_authority_bytes(a).is_err(), "malformed authority must fail");
        }
        for &(n, b) in &[("uri_backslash_confusion", &b"http://evil.com\\@good.com/"[..]), ("uri_space_in_path", b"/a b"), ("uri_nul_in_path", b"/a\x00b"), ("uri_cr_in_path", b"/a\rb"), ("uri_lf_in_path", b"/a\nb"), ("uri_empty", b""), ("uri_bad_port_overflow", b"http://example.com:99999/x"), ("uri_userinfo_double_at", b"http://a@b@c.com/")] {
            r.check(s, n, parse_target_bytes(b).is_err(), "adversarial URI must fail");
        }
        for &u in &[&b"/a/b/../c?k=%2F&v=%20"[..], b"/./a", b"http://[::1]:8080/path?q=1", b"https://example.com/a%20b"] {
            let st = parse_target_bytes(u);
            r.check(s, "uri_valid_monotonic", st.is_ok() && st == parse_target_with_browser(u, Span { off: 0, len: u.len() as u32 }, true), "URI monotonicity");
        }
    }

    fn run_rfc9651_structured_fields(r: &mut ConformanceReport) {
        let s = "rfc9651_structured_fields";
        let cases: &[PrioCase<'_>] = &[
            ("prio_empty_default", b"", Some((3, false))), ("prio_u0_inc", b"u=0, i", Some((0, true))), ("prio_u7_bool_true", b"u=7, i=?1", Some((7, true))),
            ("prio_u2_bool_false", b"u=2, i=?0", Some((2, false))), ("prio_unknown_params_ignored", b"u=1;foo=bar, x=99, i", Some((1, true))),
            ("prio_out_of_range_u8_ignored", b"u=8, i", Some((3, true))), ("prio_negative_u_ignored", b"u=-1", Some((3, false))), ("prio_dup_key_last_wins", b"u=1, u=5", Some((5, false))),
            ("prio_ctl_crlf_rejected", b"u=1\r\n", None), ("prio_ctl_nul_rejected", b"u=1\x00", None),
        ];
        for &(name, raw, exp) in cases {
            let (h2p, h3p) = (StreamPriority::try_parse(raw), H3Priority::parse(raw));
            r.check(s, name, exp.map_or(h2p.is_none() && h3p.is_none(), |(u, i)| h2p == Some(StreamPriority { urgency: u, incremental: i }) && h3p == Some(H3Priority { urgency: u, incremental: i })), "Priority parse mismatch");
            if let (Some(p2), Some(p3)) = (h2p, h3p) {
                let (mut b2, mut b3) = (Vec::new(), Vec::new());
                r.check(s, name, p2.encode(&mut b2).is_ok() && p3.encode(&mut b3).is_ok() && b2 == b3 && StreamPriority::try_parse(&b2) == Some(p2) && H3Priority::parse(&b3) == Some(p3), "Priority encode RT");
            }
        }
        r.check_all(s, &[
            ("cc_empty_list_elements", parse_cache_control(b", , max-age=10, ").is_ok_and(|c| c.max_age == Some(10)), "empty list elements"),
            ("cc_escaped_quote_param", parse_cache_control(b"no-cache=\"X-Foo, \\\"Bar\\\"\", max-age=5").is_ok_and(|c| c.no_cache() && c.max_age == Some(5)), "escaped quote"),
            ("cc_unterminated_quote_rejected", parse_cache_control(b"private=\"unterminated").is_err(), "unterminated quote"),
        ]);
    }

    fn run_loopback_tcp_conformance(r: &mut ConformanceReport) {
        let s = "loopback_tcp_h1_h2c";
        let Ok(h1_l) = TcpListener::bind("127.0.0.1:0") else { r.check(s, "h1_bind_loopback", false, "bind H1 failed"); return };
        let h1_addr = h1_l.local_addr().unwrap();
        let h1_srv = thread::spawn(move || { for _ in 0..4 { let Ok((st, _)) = h1_l.accept() else { break }; serve_h1_conn(st); } });
        for &(n, req, pre, suf) in &[
            ("h1_loopback_valid_get", &b"GET /v1 HTTP/1.1\r\nHost: localhost\r\n\r\n"[..], &b"HTTP/1.1 200 OK\r\n"[..], &b"OK:0"[..]),
            ("h1_loopback_chunked_post_trailers", b"POST /v1 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nworld\r\n0\r\nX-Sig: ok\r\n\r\n", b"HTTP/1.1 200 OK\r\n", b"OK:5"),
            ("h1_loopback_reject_cl_te_smuggle", b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD"),
            ("h1_loopback_reject_obs_fold", b"GET / HTTP/1.1\r\nHost: localhost\r\nX-A: 1\r\n 2\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n", b"BAD"),
        ] {
            r.check(s, n, h1_exchange(h1_addr, req).is_ok_and(|b| b.starts_with(pre) && b.ends_with(suf)), "H1 loopback check failed");
        }
        r.check(s, "h1_loopback_server_clean_exit", h1_srv.join().is_ok(), "H1 server panicked");

        let Ok(h2_l) = TcpListener::bind("127.0.0.1:0") else { r.check(s, "h2c_bind_loopback", false, "bind H2 failed"); return };
        let h2_addr = h2_l.local_addr().unwrap();
        let h2_srv = thread::spawn(move || { for _ in 0..3 { let Ok((st, _)) = h2_l.accept() else { break }; serve_h2_conn(st, b"pong", b"bad_frame"); } });
        let h2_ok = h2c_client_roundtrip(h2_addr, *b"rfc9113!", b"/ping", b"pong", b"rfc9113-loopback");
        r.check_all(s, &[
            ("h2c_loopback_preface_and_settings", h2_ok.as_ref().is_ok_and(|x| x.0), "h2c handshake failed"),
            ("h2c_loopback_ping_ack", h2_ok.as_ref().is_ok_and(|x| x.1), "h2c PING/ACK failed"),
            ("h2c_loopback_get_headers_data", h2_ok.as_ref().is_ok_and(|x| x.2), "h2c GET failed"),
            ("h2c_loopback_post_headers_data_echo", h2_ok.as_ref().is_ok_and(|x| x.3), "h2c POST echo failed"),
        ]);
        let h2_rst_and_goaway = (|| -> Result<(bool, bool, bool), String> {
            let mut c = TcpStream::connect(h2_addr).map_err(|e| e.to_string())?;
            c.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
            let (mut cli, mut w, mut rb, mut bad_blk) = (H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new(), Vec::new());
            cli.write_client_preface(&mut w).and_then(|_| cli.send_local_settings(&mut w)).map_err(|e| format!("{e:?}"))?;
            c.write_all(&w).map_err(|e| e.to_string())?;
            for _ in 0..2 { read_h2_frame(&mut c, &mut rb)?; let _ = cli.feed_frame(&rb); }
            HpackEncoder::new(0).encode_into(&[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b"Host", b"bad")], &mut bad_blk);
            w.clear(); encode_frame(&Frame::Headers { stream_id: 1, end_stream: true, end_headers: true, priority: None, header_block: &bad_blk, pad_len: 0 }, &mut w).map_err(|e| format!("{e:?}"))?;
            c.write_all(&w).map_err(|e| e.to_string())?;
            read_h2_frame(&mut c, &mut rb)?;
            let got_rst = matches!(parse_frame(&rb, MIN_MAX_FRAME_SIZE), Ok((Frame::RstStream { stream_id: 1, error_code: ErrorCode::ProtocolError }, _)));
            w.clear(); cli.send_ping(*b"alive123", false, &mut w).map_err(|e| format!("{e:?}"))?;
            c.write_all(&w).map_err(|e| e.to_string())?;
            read_h2_frame(&mut c, &mut rb)?;
            let stayed_alive = matches!(cli.feed_frame(&rb), Ok((H2Event::Ping { ack: true, opaque_data }, _)) if opaque_data == *b"alive123");
            c.write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, b'x']).map_err(|e| e.to_string())?;
            read_h2_frame(&mut c, &mut rb)?;
            let got_goaway = matches!(cli.feed_frame(&rb), Ok((H2Event::GoAway { error_code: ErrorCode::ProtocolError, .. }, _)));
            Ok((got_rst, stayed_alive, got_goaway))
        })();
        let h2_oversize = (|| -> Result<bool, String> {
            let mut c = TcpStream::connect(h2_addr).map_err(|e| e.to_string())?;
            c.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
            let (mut cli, mut w, mut rb) = (H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
            cli.write_client_preface(&mut w).and_then(|_| cli.send_local_settings(&mut w)).map_err(|e| format!("{e:?}"))?;
            c.write_all(&w).map_err(|e| e.to_string())?;
            for _ in 0..2 { read_h2_frame(&mut c, &mut rb)?; let _ = cli.feed_frame(&rb); }
            c.write_all(&[0, 0x40, 1, 0, 0, 0, 0, 0, 1]).map_err(|e| e.to_string())?;
            read_h2_frame(&mut c, &mut rb)?;
            Ok(matches!(cli.feed_frame(&rb), Ok((H2Event::GoAway { error_code: ErrorCode::FrameSizeError, .. }, _))))
        })();
        r.check_all(s, &[
            ("h2c_loopback_stream_error_rst_stream", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.0), "stream error must emit RST_STREAM"),
            ("h2c_loopback_conn_alive_after_rst_stream", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.1), "conn must stay alive after RST_STREAM"),
            ("h2c_loopback_invalid_data_stream_zero_goaway", h2_rst_and_goaway.as_ref().is_ok_and(|x| x.2), "DATA on stream 0 must trigger GOAWAY"),
            ("h2c_loopback_oversize_frame_goaway_frame_size_error", h2_oversize == Ok(true), "oversize frame must trigger GOAWAY(FrameSizeError)"),
            ("h2c_loopback_server_clean_exit", h2_srv.join().is_ok(), "H2 server panicked"),
        ]);
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ConformanceCli { help: bool, strict: bool, corpora_dir: Option<PathBuf> }
    fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ConformanceCli, String> {
        let (args, mut help, mut strict, mut corpora_dir, mut i): (Vec<String>, _, _, _, _) = (args.into_iter().map(|s| s.as_ref().to_string()).collect(), false, false, None, 0);
        while i < args.len() {
            let (fl, inl) = split_flag(&args[i]);
            match fl {
                "-h" | "--help" if inl.is_none() => help = true,
                "--strict" if inl.is_none() => strict = true,
                "--corpora-dir" => corpora_dir = Some(PathBuf::from(take_flag_val(&args, &mut i, fl, inl)?)),
                _ => return Err(format!("unknown argument '{}'", args[i])),
            }
            i += 1;
        }
        Ok(ConformanceCli { help, strict, corpora_dir })
    }

    fn parse_json_bytes(raw: &[u8]) -> Result<JVal, String> { parse_json_value(std::str::from_utf8(raw).map_err(|_| "utf8")?) }
    fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
        let b = s.as_bytes();
        if !b.len().is_multiple_of(2) { return Err("odd hex".into()); }
        let nib = |c: u8| match c { b'0'..=b'9' => Ok::<u8, String>(c - b'0'), b'a'..=b'f' => Ok(c - b'a' + 10), b'A'..=b'F' => Ok(c - b'A' + 10), _ => Err("hex".into()) };
        b.as_chunks::<2>().0.iter().map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?)).collect()
    }
    fn sorted_paths(dir: &Path, pred: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| pred(p)).collect();
        v.sort(); v
    }

    fn run_hpack_test_case_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let (s, mut stories, mut cases_ok, mut rt_stories, mut rt_cases) = ("corpora_hpack_test_case", 0usize, 0usize, 0usize, 0usize);
        fn extract_hdrs(hdrs: &[JVal]) -> Vec<(&[u8], &[u8])> {
            hdrs.iter().filter_map(|h| if let Some([(k, JVal::Str(v))]) = h.as_obj() { Some((k.as_bytes(), v.as_bytes())) } else { None }).collect()
        }
        for d in sorted_paths(root, |p| p.is_dir()) {
            let name = d.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, ".git" | "raw-data" | "util") { continue; }
            for sf in sorted_paths(&d, |p| p.extension().and_then(|x| x.to_str()) == Some("json")) {
                let Some(val) = fs::read(&sf).ok().and_then(|raw| parse_json_bytes(&raw).ok()) else { continue };
                let Some(cases) = val.get("cases").and_then(JVal::as_arr) else { continue };
                stories += 1;
                let (mut dec, mut sc, mut ok) = (HpackDecoder::default(), HeaderBlockScratch::new(), true);
                for c in cases {
                    if let Some(sz) = c.get("header_table_size").and_then(JVal::as_i64) && sz >= 0 { dec.set_protocol_max_table_size(sz as usize); }
                    let (Some(wh), Some(hdrs)) = (c.get("wire").and_then(JVal::as_str), c.get("headers").and_then(JVal::as_arr)) else { continue };
                    let Ok(wire) = decode_hex(wh) else { ok = false; break; };
                    let exp = extract_hdrs(hdrs);
                    if dec.decode_into(&wire, &mut sc, 1_048_576).is_err() || sc.iter().collect::<Vec<_>>() != exp { ok = false; break; }
                    cases_ok += 1;
                }
                r.check(s, &format!("{name}/{}", sf.file_name().and_then(|n| n.to_str()).unwrap_or("story")), ok, "HPACK story mismatch");
            }
        }
        let raw_dir = root.join("raw-data");
        if raw_dir.is_dir() {
            for sf in sorted_paths(&raw_dir, |p| p.extension().and_then(|x| x.to_str()) == Some("json")) {
                let Some(val) = fs::read(&sf).ok().and_then(|raw| parse_json_bytes(&raw).ok()) else { continue };
                let Some(cases) = val.get("cases").and_then(JVal::as_arr) else { continue };
                rt_stories += 1;
                let (mut enc, mut dec, mut sc, mut wire, mut ok) = (HpackEncoder::new(4096), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new(), true);
                for c in cases {
                    let Some(hdrs) = c.get("headers").and_then(JVal::as_arr) else { continue };
                    let exp = extract_hdrs(hdrs);
                    wire.clear(); enc.encode_into(&exp, &mut wire);
                    if dec.decode_into(&wire, &mut sc, 1_048_576).is_err() || sc.iter().collect::<Vec<_>>() != exp { ok = false; break; }
                    rt_cases += 1;
                }
                r.check(s, &format!("raw-data/{}", sf.file_name().and_then(|n| n.to_str()).unwrap_or("story")), ok, "HPACK encoder round-trip mismatch");
            }
        }
        if stories > 0 || rt_stories > 0 { println!("  [corpora] hpack-test-case: stories={stories} cases={cases_ok} raw_rt_stories={rt_stories} raw_rt_cases={rt_cases}"); }
        stories + rt_stories
    }
    fn run_structured_fields_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let (s, mut checked) = ("corpora_structured_fields", 0usize);
        for (fname, def_ty) in [("dictionary.json", "dictionary"), ("param-dict.json", "dictionary"), ("list.json", "list"), ("param-list.json", "list"), ("item.json", "item")] {
            let Ok(raw) = fs::read(root.join(fname)) else { continue };
            let Ok(val) = parse_json_bytes(&raw) else { r.check(s, fname, false, "bad JSON"); continue };
            let Some(arr) = val.as_arr() else { continue };
            let ok = arr.iter().all(|item| {
                let Some(lines) = item.get("raw").and_then(JVal::as_arr) else { return true };
                let wire = lines.iter().filter_map(JVal::as_str).collect::<Vec<_>>().join(", ");
                let wb = wire.as_bytes();
                let hty = item.get("header_type").and_then(JVal::as_str).unwrap_or(def_ty);
                let (must_fail, can_fail) = (item.get("must_fail").and_then(JVal::as_bool).unwrap_or(false), item.get("can_fail").and_then(JVal::as_bool).unwrap_or(false));
                let sfv_ok = match hty { "dictionary" => sfv::parse_dict(wb).all(|x| x.is_ok()), "list" => sfv::parse_list(wb).all(|x| x.is_ok()), "item" => sfv::parse_item(wb).is_ok(), _ => true };
                if (must_fail && sfv_ok) || (!must_fail && !can_fail && !sfv_ok) { return false; }
                if hty == "dictionary" {
                    let (h2p, h3p) = (StreamPriority::try_parse(wb), H3Priority::parse(wb));
                    if h2p.map(|p| (p.urgency, p.incremental)) != h3p.map(|p| (p.urgency, p.incremental)) { return false; }
                    if let (Some(p2), Some(p3)) = (h2p, h3p) {
                        let (mut b2, mut b3) = (Vec::new(), Vec::new());
                        if p2.encode(&mut b2).is_err() || p3.encode(&mut b3).is_err() || b2 != b3 || StreamPriority::try_parse(&b2) != Some(p2) || H3Priority::parse(&b3) != Some(p3) { return false; }
                    }
                }
                checked += 1; true
            });
            r.check(s, fname, ok, "structured-field-tests SFV/Priority mismatch");
        }
        if checked > 0 { println!("  [corpora] structured-field-tests: cases={checked}"); }
        checked
    }
    fn run_wpt_url_corpus(r: &mut ConformanceReport, path: &Path) -> usize {
        let (s, Ok(raw)) = ("corpora_wpt_url", fs::read(path)) else { return 0 };
        let Ok(val) = parse_json_bytes(&raw) else { r.check(s, "parse_urltestdata_json", false, "bad WPT JSON"); return 0 };
        let Some(arr) = val.as_arr() else { return 0 };
        let (mut checked, mut ok) = (0usize, true);
        for it in arr {
            let Some(inp) = it.get("input").and_then(JVal::as_str) else { continue };
            let (b, no_base) = (inp.as_bytes(), matches!(it.get("base"), None | Some(JVal::Null)));
            let fast = parse_target_bytes(b);
            if fast != marbhttp_header_secure::uri::parse_target_bytes(b) || parse_authority_bytes(b) != marbhttp_header_secure::uri::parse_authority_bytes(b) || u32::try_from(b.len()).is_ok_and(|len| fast.is_ok() && parse_target_with_browser(b, Span { off: 0, len }, true) != fast) { ok = false; break; }
            if no_base {
                let fail = it.get("failure").and_then(JVal::as_bool) == Some(true);
                if fail { if matches!(fast, Ok(t) if t.form() == TargetForm::Absolute) { ok = false; break; } }
                else if let Ok(t) = fast && t.form() == TargetForm::Absolute {
                    let sch_ok = it.get("scheme").and_then(JVal::as_str).is_none_or(|x| t.scheme_slice(b).is_some_and(|s| s.eq_ignore_ascii_case(x.as_bytes())));
                    let port_ok = it.get("port").and_then(JVal::as_str).filter(|p| !p.is_empty()).and_then(|p| p.parse::<u16>().ok()).is_none_or(|p| t.authority().and_then(|a| a.port) == Some(p));
                    let q_ok = it.get("search").and_then(JVal::as_str).and_then(|q| q.strip_prefix('?')).is_none_or(|q| t.query_slice(b) == Some(q.as_bytes()));
                    let h_ok = it.get("host").and_then(JVal::as_str).filter(|h| !h.is_empty() && h.is_ascii() && !h.starts_with('[') && !h.contains('%')).is_none_or(|h| t.authority().is_some_and(|a| a.host_unbracketed(b).eq_ignore_ascii_case(h.as_bytes())));
                    if !(sch_ok && port_ok && q_ok && h_ok) { ok = false; break; }
                }
            }
            checked += 1;
        }
        r.check(s, "wpt_urltestdata_parity", checked > 0 && ok, "WPT urltestdata parity/ground-truth failed");
        if checked > 0 { println!("  [corpora] wpt-url: cases={checked}"); }
        checked
    }
    type QifsBlock = Vec<(Vec<u8>, Vec<u8>)>;
    fn decode_qifs_interop_stream(raw: &[u8], cap: usize, max_blocked: u64, expected: &[QifsBlock]) -> bool {
        let (mut dec, mut sc, mut pos, mut decoded) = (QpackDecoder::new(cap, max_blocked), QpackScratch::new(), 0usize, 0usize);
        let check_sid = |sid: u64, sc: &QpackScratch| -> bool {
            let Some(exp) = sid.checked_sub(1).and_then(|i| expected.get(i as usize)) else { return false };
            sc.len() == exp.len() && sc.iter().zip(exp).all(|((k, v), (ek, ev))| k == ek.as_slice() && v == ev.as_slice())
        };
        while pos + 12 <= raw.len() {
            let sid = u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
            let len = u32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize;
            pos += 12;
            let Some(payload) = raw.get(pos..pos + len) else { return false };
            pos += len;
            if sid == 0 {
                if dec.feed_encoder_stream(payload).is_err() { return false; }
                while let Some(res) = dec.pop_unblocked(&mut sc) {
                    let Ok((usid, _)) = res else { return false };
                    if !check_sid(usid, &sc) { return false; }
                    decoded += 1;
                }
            } else {
                match dec.decode_field_section_or_block(sid, payload, &mut sc, 1_048_576) {
                    Ok(QpackDecodeStatus::Decoded(_)) => { if !check_sid(sid, &sc) { return false; } decoded += 1; }
                    Ok(QpackDecodeStatus::Blocked { .. }) => {}
                    Err(_) => return false,
                }
            }
        }
        pos == raw.len() && decoded == expected.len() && dec.blocked_stream_count() == 0
    }
    fn run_qifs_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let (s, qdir, mut blocks_ok, mut files_ok, mut interop_ok) = ("corpora_qifs", if root.join("qifs").is_dir() { root.join("qifs") } else { root.to_path_buf() }, 0usize, 0usize, 0usize);
        let mut expected_by_stem: HashMap<String, Vec<QifsBlock>> = HashMap::new();
        for f in sorted_paths(&qdir, |p| p.extension().and_then(|x| x.to_str()) == Some("qif")) {
            let Ok(text) = fs::read_to_string(&f) else { continue };
            let ((mut enc, mut dec, mut sc, mut es, mut blk), (mut cur, mut blocks, mut ok)) = ((QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new(), Vec::new(), Vec::new()), (Vec::<(Vec<u8>, Vec<u8>)>::new(), Vec::new(), true));
            let mut flush = |pairs: &mut Vec<(Vec<u8>, Vec<u8>)>, blocks: &mut Vec<Vec<(Vec<u8>, Vec<u8>)>>| -> bool {
                if pairs.is_empty() { return true; }
                let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                es.clear(); blk.clear(); enc.encode_field_section(&refs, &mut blk, Some(&mut es));
                let eq = (es.is_empty() || dec.feed_encoder_stream(&es).is_ok()) && dec.decode_field_section(&blk, &mut sc, 1_048_576).is_ok() && sc.headers().iter().map(|h| (h.name.as_slice(sc.buffer()), h.value.as_slice(sc.buffer()))).collect::<Vec<_>>() == refs;
                blocks.push(std::mem::take(pairs)); eq
            };
            for line in text.lines().map(|l| l.trim_end_matches('\r')) {
                if line.is_empty() { if !flush(&mut cur, &mut blocks) { ok = false; break; } blocks_ok += 1; }
                else if !line.starts_with('#') && let Some((k, v)) = line.split_once('\t') { cur.push((k.as_bytes().to_vec(), v.as_bytes().to_vec())); }
            }
            if ok && !cur.is_empty() { if flush(&mut cur, &mut blocks) { blocks_ok += 1; } else { ok = false; } }
            if let Some(stem) = f.file_stem().and_then(|n| n.to_str()) { expected_by_stem.insert(stem.to_string(), blocks); }
            files_ok += 1; r.check(s, f.file_name().and_then(|n| n.to_str()).unwrap_or("qif"), ok, "QPACK QIF mismatch");
        }
        let enc_dir = root.join("encoded").join("qpack-05");
        if enc_dir.is_dir() {
            for impl_dir in sorted_paths(&enc_dir, |p| p.is_dir()) {
                let impl_name = impl_dir.file_name().and_then(|n| n.to_str()).unwrap_or("impl");
                for sf in sorted_paths(&impl_dir, |p| p.is_file()) {
                    let Some(fname) = sf.file_name().and_then(|n| n.to_str()) else { continue };
                    let Some((prefix, suffix)) = fname.split_once(".out.") else { continue };
                    let parts: Vec<&str> = suffix.split('.').collect();
                    let (Some(cap), Some(blk)) = (parts.first().and_then(|x| x.parse::<usize>().ok()), parts.get(1).and_then(|x| x.parse::<u64>().ok())) else { continue };
                    let stem = prefix.strip_suffix(".qif").unwrap_or(prefix);
                    let (Some(exp), Ok(raw)) = (expected_by_stem.get(stem), fs::read(&sf)) else { continue };
                    let ok = decode_qifs_interop_stream(&raw, cap, blk, exp);
                    if ok { interop_ok += 1; }
                    r.check(s, &format!("qpack-05/{impl_name}/{fname}"), ok, "QIFS QPACK-05 interop stream mismatch");
                }
            }
        }
        if files_ok > 0 || interop_ok > 0 { println!("  [corpora] qifs: files={files_ok} blocks={blocks_ok} interop_streams={interop_ok}"); }
        files_ok + interop_ok
    }
    fn extract_py_byte_literals(src: &str) -> Vec<Vec<u8>> {
        let (b, mut i, mut out) = (src.as_bytes(), 0usize, Vec::new());
        while i + 2 < b.len() {
            if b[i] == b'b' && matches!(b[i + 1], b'"' | b'\'') && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
                let q = b[i + 1];
                i += 2; let mut cur = Vec::new();
                while i < b.len() && b[i] != q {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 1;
                        match b[i] { b'r' => cur.push(b'\r'), b'n' => cur.push(b'\n'), b't' => cur.push(b'\t'), b'\\' | b'"' | b'\'' => cur.push(b[i]), b'x' if i + 2 < b.len() => if let Ok(v) = u8::from_str_radix(&src[i + 1..i + 3], 16) { cur.push(v); i += 2; }, o => cur.push(o) }
                    } else { cur.push(b[i]); }
                    i += 1;
                }
                if cur.windows(7).any(|w| w == b"HTTP/1.") { out.push(cur); }
            }
            i += 1;
        }
        out
    }
    fn run_http_garden_corpus(r: &mut ConformanceReport, root: &Path) -> usize {
        let mut vecs: Vec<Vec<u8>> = ["tools/probe_quirks.py", "tools/mutations.py"].iter().filter_map(|rel| fs::read_to_string(root.join(rel)).ok()).flat_map(|s| extract_py_byte_literals(&s)).collect();
        vecs.extend(sorted_paths(root, |p| matches!(p.extension().and_then(|x| x.to_str()), Some("raw" | "http"))).into_iter().filter_map(|p| fs::read(p).ok()));
        if vecs.is_empty() { return 0; }
        let ok = vecs.iter().all(|v| { let (mut sp, mut sec) = (SpanReq::default(), SpanReq::default()); let sp_res = span::parse_request(v, &mut sp); !matches!(span::parse_request_secure_default(v, &mut sec), Ok(SecureStatus::Complete(o)) if !matches!(sp_res, Ok(c) if c == o.consumed && sp.count == o.header_count)) });
        r.check("corpora_http_garden", "http_garden_monotonic_security", ok, "HTTP Garden monotonicity failed");
        println!("  [corpora] http-garden: vectors={}", vecs.len());
        vecs.len()
    }
    fn is_executable_file(p: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            p.is_file() && fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            p.is_file()
        }
    }
    fn find_h2spec_bin() -> Option<PathBuf> {
        if let Some(dir) = std::env::var_os("H2SPEC_DIR").filter(|v| !v.is_empty()) {
            let cand = PathBuf::from(dir).join("h2spec");
            if is_executable_file(&cand) { return Some(cand); }
        }
        std::env::var_os("PATH").and_then(|paths| std::env::split_paths(&paths).map(|d| d.join("h2spec")).find(|p| is_executable_file(p)))
    }
    fn run_external_h2spec(r: &mut ConformanceReport, h2spec_bin: Option<&Path>, strict: bool) {
        let Some(bin) = h2spec_bin else {
            r.skip("external_tools", "h2spec", "binary not found in PATH or H2SPEC_DIR (install: go install github.com/summerwind/h2spec/cmd/h2spec@latest)", strict);
            return;
        };
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { r.check("external_tools", "h2spec", false, "failed to bind loopback H2 listener"); return; };
        let Ok(addr) = listener.local_addr() else { r.check("external_tools", "h2spec", false, "failed to read loopback address"); return; };
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !srv_stop.load(Ordering::SeqCst) {
                let Ok((st, _)) = listener.accept() else { break };
                if srv_stop.load(Ordering::SeqCst) { break; }
                thread::spawn(move || serve_h2_conn(st, b"ok", b"proto"));
            }
        });
        let status = Command::new(bin).args(["-h", "127.0.0.1", "-p", &addr.port().to_string(), "-o", "2"]).status();
        stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(addr);
        let _ = srv.join();
        r.check("external_tools", "h2spec", status.as_ref().is_ok_and(|s| s.success()), &format!("h2spec execution failed: {status:?}"));
    }
    fn run_official_corpora(r: &mut ConformanceReport, dir: &Path, strict: bool) {
        if !dir.is_dir() { r.check("external_corpora", "corpora_dir_exists", false, &format!("not found: {}", dir.display())); return; }
        for (name, p, f) in [
            ("hpack-test-case", dir.join("hpack-test-case"), run_hpack_test_case_corpus as fn(&mut ConformanceReport, &Path) -> usize),
            ("structured-field-tests", dir.join("structured-field-tests"), run_structured_fields_corpus),
            ("qifs", dir.join("qifs"), run_qifs_corpus),
            ("http-garden", dir.join("http-garden"), run_http_garden_corpus),
        ] {
            if !p.is_dir() { r.skip("external_corpora", name, &format!("missing corpus directory: {}", p.display()), strict); }
            else if f(r, &p) == 0 { r.skip("external_corpora", name, &format!("no test vectors found in {}", p.display()), strict); }
        }
        let wpt = dir.join("wpt-url").join("urltestdata.json");
        if !wpt.is_file() { r.skip("external_corpora", "wpt-url", &format!("missing corpus file: {}", wpt.display()), strict); }
        else if run_wpt_url_corpus(r, &wpt) == 0 { r.skip("external_corpora", "wpt-url", &format!("no test vectors found in {}", wpt.display()), strict); }
    }
    fn run_external_checks(r: &mut ConformanceReport, corpora_dir: Option<&Path>, h2spec_bin: Option<&Path>, strict: bool) {
        match corpora_dir {
            Some(dir) => run_official_corpora(r, dir, strict),
            None => r.skip("external_corpora", "corpora_dir", "not configured (pass --corpora-dir or set MH_CORPORA_DIR)", strict),
        }
        run_external_h2spec(r, h2spec_bin, strict);
    }
    fn run_all_conformance_with(corpora_dir: Option<&Path>, h2spec_bin: Option<&Path>, strict: bool) -> ConformanceReport {
        let mut r = ConformanceReport::default();
        run_rfc9110_9111_9112_h1spec(&mut r); run_rfc9113_h2spec_hpack(&mut r); run_rfc9114_h3spec_qpack(&mut r); run_rfc3986_uri_authority(&mut r); run_rfc9651_structured_fields(&mut r); run_loopback_tcp_conformance(&mut r);
        run_external_checks(&mut r, corpora_dir, h2spec_bin, strict);
        println!("rfc_conformance passed={} failed={} skipped={}", r.passed, r.failed, r.skipped); r
    }
    fn main() -> ExitCode {
        let cli = parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg);
        if cli.help {
            println!("Usage: rfc_conformance [OPTIONS]\n\nOptions:\n  --corpora-dir <path>   Run official upstream corpora cached at <path> (or set MH_CORPORA_DIR).\n  --strict               Fail (non-zero exit) if any external corpus or external tool (h2spec) is missing.\n  -h, --help             Print this help message and exit.");
            return ExitCode::SUCCESS;
        }
        let corpora_dir = cli.corpora_dir.or_else(|| std::env::var_os("MH_CORPORA_DIR").filter(|v| !v.is_empty()).map(PathBuf::from));
        let h2spec_bin = find_h2spec_bin();
        run_all_conformance_with(corpora_dir.as_deref(), h2spec_bin.as_deref(), cli.strict).exit_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    items! {
        #[test] fn rfc_conformance_all_vectors_pass() {
            let r = run_all_conformance_with(None, None, false);
            assert!(r.passed >= 80 && !r.has_failures() && r.skipped == 2 && r.exit_code() == ExitCode::SUCCESS, "conformance: {r:?}");
            let mut r_strict = ConformanceReport::default();
            run_external_checks(&mut r_strict, None, None, true);
            assert!(r_strict.has_failures() && r_strict.failed == 2 && r_strict.skipped == 0 && r_strict.exit_code() == ExitCode::FAILURE, "strict: {r_strict:?}");
            assert_eq!((parse_cli(["--help"]).unwrap(), parse_cli(["-h"]).unwrap(), parse_cli::<[&str; 0], _>([]).unwrap()), (ConformanceCli { help: true, strict: false, corpora_dir: None }, ConformanceCli { help: true, strict: false, corpora_dir: None }, ConformanceCli { help: false, strict: false, corpora_dir: None }));
            assert_eq!((parse_cli(["--corpora-dir", "/tmp/c", "--strict"]).unwrap(), parse_cli(["--corpora-dir=/tmp/c2"]).unwrap()), (ConformanceCli { help: false, strict: true, corpora_dir: Some("/tmp/c".into()) }, ConformanceCli { help: false, strict: false, corpora_dir: Some("/tmp/c2".into()) }));
            [&["--unknown"][..], &["--corpora-dir"], &["--corpora-dir="], &["--help=1"], &["--strict=1"]].iter().for_each(|bad| assert!(parse_cli(bad.iter().copied()).is_err(), "{bad:?}"));
        }
        #[test] fn rfc_conformance_runs_synthetic_official_corpora_offline() {
            let dir = std::env::temp_dir().join(format!("marb_corpora_test_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            for (rel, body) in [
                ("hpack-test-case/nghttp2/story_00.json", r#"{"cases":[{"seqno":0,"wire":"828684","headers":[{":method":"GET"},{":scheme":"http"},{":path":"/"}]}]}"#),
                ("hpack-test-case/raw-data/story_00.json", r#"{"cases":[{"seqno":0,"headers":[{":method":"GET"},{":scheme":"https"},{":path":"/v1"},{"x-custom":"abc"}]}]}"#),
                ("structured-field-tests/dictionary.json", r#"[{"name":"prio","raw":["u=1, i"]},{"name":"empty","raw":[""]},{"name":"bad","raw":["=bad"],"must_fail":true}]"#),
                ("wpt-url/urltestdata.json", r#"["comment",{"input":"https://example.com:8443/v1?a=1","scheme":"https","host":"example.com","port":"8443","search":"?a=1"},{"input":"http://evil.com\\@good.com/","failure":true}]"#),
                ("qifs/qifs/sample.qif", "# comment\n:method\tGET\n:scheme\thttps\n:path\t/\n\n:method\tPOST\n:path\t/v1\n"),
                ("http-garden/tools/probe_quirks.py", "V = [b\"GET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n\", b'POST / HTTP/1.1\\r\\nHost: a\\r\\nContent-Length: 5\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n']\n"),
            ] { let p = dir.join(rel); fs::create_dir_all(p.parent().unwrap()).unwrap(); fs::write(p, body).unwrap(); }
            let (mut qenc, mut es1, mut b1, mut es2, mut b2, mut stream) = (QpackEncoder::new(4096, true), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
            qenc.encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], &mut b1, Some(&mut es1));
            qenc.encode_field_section(&[(b":method", b"POST"), (b":path", b"/v1")], &mut b2, Some(&mut es2));
            for (sid, pl) in [(1u64, &b1), (2u64, &b2), (0u64, &es1), (0u64, &es2)] {
                if !pl.is_empty() { stream.extend_from_slice(&sid.to_be_bytes()); stream.extend_from_slice(&(pl.len() as u32).to_be_bytes()); stream.extend_from_slice(pl); }
            }
            let qp = dir.join("qifs/encoded/qpack-05/marb/sample.out.4096.100.0");
            fs::create_dir_all(qp.parent().unwrap()).unwrap(); fs::write(qp, &stream).unwrap();
            let (mut r, mut missing) = (ConformanceReport::default(), ConformanceReport::default());
            run_official_corpora(&mut r, &dir, true); run_official_corpora(&mut missing, &dir.join("nonexistent"), false);
            assert!(r.passed >= 7 && !r.has_failures() && r.skipped == 0 && missing.has_failures(), "synthetic corpora: {r:?}");
            let empty_dir = dir.join("empty_corpora");
            fs::create_dir_all(&empty_dir).unwrap();
            let (mut partial_default, mut partial_strict) = (ConformanceReport::default(), ConformanceReport::default());
            run_official_corpora(&mut partial_default, &empty_dir, false);
            run_official_corpora(&mut partial_strict, &empty_dir, true);
            assert!(!partial_default.has_failures() && partial_default.skipped == 5, "partial default: {partial_default:?}");
            assert!(partial_strict.has_failures() && partial_strict.failed == 5 && partial_strict.skipped == 0, "partial strict: {partial_strict:?}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mock_ok = dir.join("mock_h2spec_ok.sh");
                let mock_fail = dir.join("mock_h2spec_fail.sh");
                fs::write(&mock_ok, "#!/bin/sh\nexit 0\n").unwrap();
                fs::write(&mock_fail, "#!/bin/sh\nexit 1\n").unwrap();
                fs::set_permissions(&mock_ok, fs::Permissions::from_mode(0o755)).unwrap();
                fs::set_permissions(&mock_fail, fs::Permissions::from_mode(0o755)).unwrap();
                let mut full_strict = ConformanceReport::default();
                run_external_checks(&mut full_strict, Some(&dir), Some(&mock_ok), true);
                assert!(!full_strict.has_failures() && full_strict.skipped == 0 && full_strict.exit_code() == ExitCode::SUCCESS, "full strict: {full_strict:?}");
                let mut fail_h2spec = ConformanceReport::default();
                run_external_h2spec(&mut fail_h2spec, Some(&mock_fail), true);
                assert!(fail_h2spec.has_failures(), "failing h2spec must fail");
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
