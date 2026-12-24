use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use bench::{die_arg, items, DiffReport};
use marbhttp_body::{decode_chunked_with_trailers, BodyConfig};
use marbhttp_body_secure::{decode_secure_chunked_with_trailers, SecureBodyConfig, SecureBodyDecoder, Step};
use marbhttp_h2::{
    encode_frame, huffman_decode, huffman_encode, parse_frame, validate_h2_request, validate_h2_response, validate_h2_trailers, ErrorCode, Frame, FrameHeader, FrameType, H2Config, H2Connection, H2Event,
    HeaderBlockScratch, HpackDecoder, HpackEncoder, StreamPriority, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
};
use marbhttp_h3::{
    decode_varint, decode_varint_minimal, encode_h3_frame, encode_varint, parse_h3_frame, validate_h3_request, validate_h3_response, validate_h3_trailers, H3Config, H3Connection, H3Frame, H3Priority, QpackDecoder,
    QpackEncoder, QpackScratch,
};
use marbhttp_header::cond::{if_match, if_none_match, parse_cache_control, parse_etag, parse_http_date};
use marbhttp_header::lazy;
use marbhttp_header::range::{parse_byte_ranges_into, parse_content_range, parse_if_range, resolve_byte_ranges, ByteRangeSpec, ContentRange, IfRange, ResolvedByteRange};
use marbhttp_header::span::{self, Request as SpanReq, Response as SpanResp, SecureConfig, SecureResponseStatus, SecureStatus};
use marbhttp_header::uri::{parse_authority_bytes, parse_target_bytes, parse_target_with_browser, TargetForm};
use marbhttp_header_secure::Span;

items! {
    type HeaderList<'a> = &'a [(&'a [u8], &'a [u8])];
    type PrioCase<'a> = (&'a str, &'a [u8], Option<(u8, bool)>);

    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    struct ConformanceReport { passed: usize, failed: usize }
    impl ConformanceReport {
        fn check(&mut self, suite: &str, name: &str, cond: bool, detail: &str) {
            if cond { self.passed += 1; } else { self.failed += 1; eprintln!("[FAIL] {suite}::{name}: {detail}"); }
        }
    }
    impl DiffReport for ConformanceReport { fn has_failures(&self) -> bool { self.failed > 0 } }

    fn h1_req_ok(raw: &[u8]) -> bool { matches!(span::parse_request_secure_default(raw, &mut SpanReq::default()), Ok(SecureStatus::Complete(_))) }
    fn h1_resp_ok(raw: &[u8]) -> bool { matches!(span::parse_response_secure_default(raw, &mut SpanResp::default()), Ok(SecureResponseStatus::Complete(_))) }
    fn h2_decode_pairs(pairs: HeaderList<'_>, sc: &mut HeaderBlockScratch) -> bool {
        let mut blk = Vec::new();
        HpackEncoder::new(0).encode_into(pairs, &mut blk);
        HpackDecoder::default().decode_into(&blk, sc, 65_536).is_ok()
    }
    fn h3_decode_pairs(pairs: HeaderList<'_>, sc: &mut QpackScratch) -> bool {
        let mut blk = Vec::new();
        QpackEncoder::new(0, false).encode_field_section(pairs, &mut blk, None);
        QpackDecoder::new(0, 0).decode_field_section(&blk, sc, 65_536).is_ok()
    }

    fn run_rfc9110_9111_9112_h1spec(r: &mut ConformanceReport) {
        let s = "rfc9110_9111_9112";
        r.check(s, "valid_get_11", h1_req_ok(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"), "valid GET rejected");
        r.check(s, "valid_resp_200", h1_resp_ok(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), "valid 200 rejected");
        let obs_fold: &[(&str, &[u8])] = &[
            ("obs_fold_sp", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n 2\r\n\r\n"),
            ("obs_fold_htab", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n\t2\r\n\r\n"),
            ("obs_fold_cl", b"POST / HTTP/1.1\r\nHost: example.com\r\n Content-Length: 5\r\n\r\n"),
        ];
        obs_fold.iter().for_each(|&(n, b)| r.check(s, n, !h1_req_ok(b), "obs-fold must be rejected"));
        r.check(s, "obs_fold_resp", !h1_resp_ok(b"HTTP/1.1 200 OK\r\nX-A: 1\r\n 2\r\n\r\n"), "obs-fold response must be rejected");
        let folded = b"GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n";
        if let Ok((head, _)) = lazy::parse_head(folded) { r.check(s, "lazy_detects_obs_fold", lazy::has_folded_line(folded, &head), "lazy must detect folded line"); }
        let bad_lines: &[(&str, &[u8])] = &[
            ("bare_lf_req_line", b"GET / HTTP/1.1\nHost: example.com\r\n\r\n"), ("bare_lf_headers", b"GET / HTTP/1.1\r\nHost: example.com\n\n"),
            ("bare_cr_req_line", b"GET / HTTP/1.1\rHost: example.com\r\n\r\n"), ("bare_cr_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: foo\rbar\r\n\r\n"),
            ("nul_in_name", b"GET / HTTP/1.1\r\nHo\x00st: example.com\r\n\r\n"), ("nul_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: a\x00b\r\n\r\n"),
            ("space_before_colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A : 1\r\n\r\n"), ("tab_before_colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A\t: 1\r\n\r\n"),
        ];
        bad_lines.iter().for_each(|&(n, b)| r.check(s, n, !h1_req_ok(b), "malformed line/CTL must be rejected"));
        let framing_smuggle: &[(&str, &[u8])] = &[
            ("cl_and_te", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"),
            ("te_and_cl", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"),
            ("dup_cl_conflict", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"),
            ("dup_te_chunked", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"),
            ("te_nonfinal_chunked", b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"),
            ("cl_plus_sign", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n"),
            ("cl_minus_sign", b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -5\r\n\r\n"),
            ("dup_host", b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n"),
            ("missing_host_11", b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n"),
        ];
        framing_smuggle.iter().for_each(|&(n, b)| r.check(s, n, !h1_req_ok(b), "ambiguous framing must be rejected"));
        let (bcfg, scfg, mut out) = (BodyConfig::default(), SecureBodyConfig::default(), Vec::new());
        let ok_ext = decode_chunked_with_trailers(b"5;ext=1;q=\"a\\\"b\"\r\nhello\r\n0\r\n\r\n", &bcfg, |c| out.extend_from_slice(c));
        r.check(s, "chunk_ext_valid", ok_ext.is_ok() && out == b"hello", "valid chunk-ext failed");
        let bad_chunks: &[(&str, &[u8])] = &[
            ("chunk_overflow_17hex", b"10000000000000000\r\n\r\n"), ("chunk_u64_max", b"ffffffffffffffff\r\n\r\n"),
            ("chunk_ext_unterminated_quote", b"4;a=\"unterminated\r\nWiki\r\n0\r\n\r\n"), ("chunk_ext_ctl_in_quote", b"4;a=\"\x00\"\r\nWiki\r\n0\r\n\r\n"),
            ("chunk_bare_lf", b"5\nhello\n0\n\n"), ("chunk_plus_size", b"+5\r\nhello\r\n0\r\n\r\n"),
            ("chunk_forbidden_trailer_cl", b"0\r\nContent-Length: 5\r\n\r\n"), ("chunk_forbidden_trailer_te", b"0\r\nTransfer-Encoding: chunked\r\n\r\n"),
            ("chunk_forbidden_trailer_host", b"0\r\nHost: evil.com\r\n\r\n"),
        ];
        bad_chunks.iter().for_each(|&(n, b)| r.check(s, n, decode_secure_chunked_with_trailers(b, &scfg, |_| {}).is_err(), "malformed/forbidden chunk must be rejected"));
        let cc = parse_cache_control(b"public, max-age=3600, s-maxage=60, stale-while-revalidate=30, immutable, must-revalidate").ok();
        r.check(s, "cc_valid_directives", cc.is_some_and(|c| c.public() && c.immutable() && c.must_revalidate() && c.max_age == Some(3600) && c.s_maxage == Some(60) && c.stale_while_revalidate == Some(30)), "valid Cache-Control parse failed");
        r.check(s, "cc_quoted_private", parse_cache_control(b"private=\"Set-Cookie, Authorization\", no-store").is_ok(), "quoted Cache-Control failed");
        r.check(s, "cc_invalid_neg_age_ignored", parse_cache_control(b"max-age=-1").is_ok_and(|c| c.max_age.is_none()), "negative max-age must be ignored per RFC 9111");
        r.check(s, "cc_invalid_alpha_age_ignored", parse_cache_control(b"max-age=abc").is_ok_and(|c| c.max_age.is_none()), "non-numeric max-age must be ignored per RFC 9111");
        r.check(s, "cc_empty_value_rejected", parse_cache_control(b"max-age=").is_err(), "empty directive value must fail");
        let (mut specs, mut resolved) = ([ByteRangeSpec::From(0); 8], [ResolvedByteRange { start: 0, end: 0 }; 8]);
        r.check(s, "range_valid_multi", parse_byte_ranges_into(b"bytes=0-499, 500-999, -200, 9000-", &mut specs) == Ok(4), "valid multi-range failed");
        r.check(s, "range_invalid_rev", parse_byte_ranges_into(b"bytes=10-5", &mut specs).is_err(), "reversed range must fail");
        let zero_suf = parse_byte_ranges_into(b"bytes=-0", &mut specs) == Ok(1) && specs[0] == ByteRangeSpec::Suffix(0) && resolve_byte_ranges(&specs[..1], 1000, &mut resolved) == Ok(0);
        r.check(s, "range_zero_suffix_unsat", zero_suf, "bytes=-0 must be unsatisfiable per RFC 9110");
        r.check(s, "range_invalid_overflow", parse_byte_ranges_into(b"bytes=18446744073709551616-0", &mut specs).is_err(), "overflow range must fail");
        r.check(s, "content_range_valid", parse_content_range(b"bytes 0-499/1234") == Ok(ContentRange::Bytes { start: 0, end: 499, complete_len: Some(1234) }), "valid Content-Range failed");
        r.check(s, "content_range_unsat", parse_content_range(b"bytes */1234") == Ok(ContentRange::Unsatisfied { complete_len: 1234 }), "unsatisfied Content-Range failed");
        r.check(s, "content_range_bad_bounds", parse_content_range(b"bytes 500-400/1234").is_err(), "inverted Content-Range must fail");
        r.check(s, "if_range_strong_etag", matches!(parse_if_range(b"\"abc\""), Ok(IfRange::EntityTag(b"\"abc\""))), "strong If-Range ETag failed");
        r.check(s, "if_range_weak_etag_rejected", parse_if_range(b"W/\"abc\"").is_err(), "weak ETag in If-Range must be rejected");
        r.check(s, "if_range_http_date", matches!(parse_if_range(b"Wed, 21 Oct 2015 07:28:00 GMT"), Ok(IfRange::HttpDate(_))), "HTTP-date If-Range failed");
        let (strong, weak) = (parse_etag(b"\"v1\"").ok(), parse_etag(b"W/\"v1\"").ok());
        r.check(s, "etag_strong_weak_semantics", strong.is_some_and(|st| weak.is_some_and(|wk| st.weak_eq(&wk) && !st.strong_eq(&wk) && st.strong_eq(&st) && !wk.strong_eq(&wk))), "ETag comparison semantics mismatch");
        r.check(s, "if_match_rejects_weak", strong.is_some_and(|st| if_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-Match must use strong comparison");
        r.check(s, "if_none_match_uses_weak", strong.is_some_and(|st| if_none_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-None-Match must use weak comparison");
        r.check(s, "http_date_leap_valid", parse_http_date(b"Thu, 29 Feb 2024 12:00:00 GMT").is_ok(), "leap day 2024 failed");
        r.check(s, "http_date_nonleap_invalid", parse_http_date(b"Wed, 29 Feb 2023 12:00:00 GMT").is_err(), "invalid non-leap day accepted");
    }

    fn run_rfc9113_h2spec_hpack(r: &mut ConformanceReport) {
        let (s, sec_cfg, mut dec, mut sc) = ("rfc9113_h2spec_hpack", SecureConfig::new(), HpackDecoder::default(), HeaderBlockScratch::new());
        let c21: &[u8] = &[0x40, 0x0a, b'c', b'u', b's', b't', b'o', b'm', b'-', b'k', b'e', b'y', 0x0d, b'c', b'u', b's', b't', b'o', b'm', b'-', b'h', b'e', b'a', b'd', b'e', b'r'];
        r.check(s, "hpack_rfc7541_c2_1", dec.decode_into(c21, &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == vec![(&b"custom-key"[..], &b"custom-header"[..])], "RFC 7541 C.2.1 decode failed");
        let mut hdec = HpackDecoder::default();
        let c41: &[u8] = &[0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        r.check(s, "hpack_rfc7541_c4_1_huffman", hdec.decode_into(c41, &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == vec![(&b":method"[..], &b"GET"[..]), (&b":scheme"[..], &b"http"[..]), (&b":path"[..], &b"/"[..]), (&b":authority"[..], &b"www.example.com"[..])], "RFC 7541 C.4.1 Huffman decode failed");
        let c42: &[u8] = &[0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        r.check(s, "hpack_rfc7541_c4_2_dyn_huffman", hdec.decode_into(c42, &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == vec![(&b":method"[..], &b"GET"[..]), (&b":scheme"[..], &b"http"[..]), (&b":path"[..], &b"/"[..]), (&b":authority"[..], &b"www.example.com"[..]), (&b"cache-control"[..], &b"no-cache"[..])], "RFC 7541 C.4.2 dynamic+Huffman decode failed");
        let (mut hbuf, mut hout, sample) = (Vec::new(), Vec::new(), b"Mozilla/5.0 (X11; Linux x86_64) marbhttp-conformance/1.0\t\x7e");
        huffman_encode(sample, &mut hbuf);
        r.check(s, "huffman_roundtrip", huffman_decode(&hbuf, &mut hout, 256).is_ok() && hout == sample, "Huffman round-trip failed");
        for &(n, raw, msg) in &[("huffman_bad_padding_zeros", &[0x00u8][..], "non-1s Huffman padding must fail"), ("huffman_overlong_padding_8bits", &[0xff][..], ">7-bit Huffman padding must fail"), ("huffman_eos_symbol", &[0xff, 0xff, 0xff, 0xff][..], "EOS symbol in Huffman must fail")] {
            hout.clear();
            r.check(s, n, huffman_decode(raw, &mut hout, 64).is_err(), msg);
        }
        let bad_hpack: &[(&str, &[u8])] = &[
            ("hpack_index_zero", &[0x80]), ("hpack_oob_dyn_index", &[0xbe]), ("hpack_overlong_int", &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]),
            ("hpack_tsu_after_header", &[0x82, 0x20]), ("hpack_tsu_exceeds_max", &[0x3f, 0xe2, 0x1f]),
        ];
        bad_hpack.iter().for_each(|&(n, b)| r.check(s, n, HpackDecoder::default().decode_into(b, &mut sc, 65_536).is_err(), "malformed HPACK must be rejected"));
        let invalid_h2_reqs: &[(&str, HeaderList<'_>)] = &[
            ("h2_pseudo_after_regular", &[(b":method", b"GET"), (b"x-a", b"1"), (b":scheme", b"https"), (b":path", b"/")]),
            ("h2_dup_method", &[(b":method", b"GET"), (b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/")]),
            ("h2_uppercase_name", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"Host", b"a.com")]),
            ("h2_forbidden_connection", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"connection", b"keep-alive")]),
            ("h2_forbidden_te_chunked", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"transfer-encoding", b"chunked")]),
            ("h2_forbidden_upgrade", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"upgrade", b"h2c")]),
            ("h2_invalid_te_gzip", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"te", b"gzip")]),
            ("h2_missing_path", &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com")]),
            ("h2_connect_with_path", &[(b":method", b"CONNECT"), (b":authority", b"a.com:443"), (b":path", b"/")]),
            ("h2_crlf_in_value", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-a", b"v\r\nX-Evil: 1")]),
            ("h2_nul_in_value", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-a", b"v\x00x")]),
        ];
        invalid_h2_reqs.iter().for_each(|&(n, hs)| r.check(s, n, h2_decode_pairs(hs, &mut sc) && validate_h2_request(&sc, &sec_cfg).is_err(), "invalid H2 request must be rejected"));
        r.check(s, "h2_valid_te_trailers", h2_decode_pairs(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"te", b"trailers")], &mut sc) && validate_h2_request(&sc, &sec_cfg).is_ok(), "valid te: trailers rejected");
        r.check(s, "h2_valid_resp", h2_decode_pairs(&[(b":status", b"200"), (b"content-length", b"0")], &mut sc) && validate_h2_response(&sc, &sec_cfg).is_ok(), "valid H2 response rejected");
        r.check(s, "h2_trailer_with_pseudo_rejected", h2_decode_pairs(&[(b":status", b"200"), (b"x-sig", b"abc")], &mut sc) && validate_h2_trailers(&sc, &sec_cfg).is_err(), "pseudo-header in H2 trailer must be rejected");
        let bad_frames: &[(&str, &[u8], &str)] = &[
            ("h2_frame_oversize", &[0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01], "oversized frame must fail"),
            ("h2_data_stream_zero", &[0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, b'a'], "DATA on stream 0 must fail"),
            ("h2_bad_padding", &[0x00, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00], "pad_len >= payload must fail"),
            ("h2_settings_nonzero_stream", &[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x01], "SETTINGS on stream != 0 must fail"),
            ("h2_settings_bad_len", &[0x00, 0x00, 0x05, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0], "SETTINGS len % 6 != 0 must fail"),
            ("h2_ping_bad_len", &[0x00, 0x00, 0x07, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 7], "PING len != 8 must fail"),
            ("h2_window_update_zero", &[0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0], "WINDOW_UPDATE increment=0 must fail"),
        ];
        bad_frames.iter().for_each(|&(n, b, m)| r.check(s, n, parse_frame(b, MIN_MAX_FRAME_SIZE).is_err(), m));
        let (mut conn, mut wire, mut fh) = (H2Connection::new(H2Config::new()), Vec::new(), [0u8; 9]);
        let _ = conn.feed_preface(CLIENT_PREFACE);
        let _ = encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire);
        let _ = conn.feed_frame(&wire);
        wire.clear();
        let _ = FrameHeader { length: 1, frame_type: FrameType::Headers, flags: 0, stream_id: 1 }.encode(&mut fh);
        wire.extend_from_slice(&fh);
        wire.push(0x82);
        let _ = conn.feed_frame(&wire);
        wire.clear();
        let _ = encode_frame(&Frame::Ping { ack: false, opaque_data: [0; 8] }, &mut wire);
        r.check(s, "h2_continuation_interleave_ping", conn.feed_frame(&wire).is_err(), "PING during CONTINUATION must fail");
        // Stateful multi-frame H2: HEADERS + DATA + trailers, DATA after END_STREAM rejected, GOAWAY stream rejection
        let (mut srv, mut cli, mut c2s) = (H2Connection::new(H2Config::new()), H2Connection::new_client(H2Config::new()), Vec::new());
        let _ = cli.write_client_preface(&mut c2s);
        let _ = cli.send_local_settings(&mut c2s);
        let s1 = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/m")], false, &mut c2s).unwrap();
        let _ = cli.send_data(s1, b"chunk1", false, &mut c2s);
        let _ = cli.send_trailers(s1, &[(b"x-digest", b"ok")], &mut c2s);
        let mut pos = srv.feed_preface(&c2s).unwrap();
        let (mut saw_req, mut saw_data, mut saw_trl) = (false, false, false);
        while pos < c2s.len() {
            let (ev, n) = srv.feed_frame(&c2s[pos..]).unwrap();
            pos += n;
            match ev {
                H2Event::RequestHeaders { stream_id, .. } if stream_id == s1 => saw_req = true,
                H2Event::Data { stream_id, data, .. } if stream_id == s1 && data == b"chunk1" => saw_data = true,
                H2Event::Trailers { stream_id, .. } if stream_id == s1 => saw_trl = true,
                _ => {}
            }
        }
        r.check(s, "h2_stateful_headers_data_trailers", saw_req && saw_data && saw_trl, "stateful H2 HEADERS+DATA+trailers failed");
        let mut bad_after_es = Vec::new();
        let _ = encode_frame(&Frame::Data { stream_id: s1, end_stream: true, data: b"late", pad_len: 0 }, &mut bad_after_es);
        r.check(s, "h2_stateful_data_after_end_stream_rejected", srv.feed_frame(&bad_after_es).is_err(), "DATA after END_STREAM must fail");
    }

    fn run_rfc9114_h3spec_qpack(r: &mut ConformanceReport) {
        let (s, sec_cfg) = ("rfc9114_h3spec_qpack", SecureConfig::new());
        for &(val, exp_len) in &[(0u64, 1usize), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), ((1u64 << 62) - 1, 8)] {
            let mut buf = [0u8; 8];
            let enc_len = encode_varint(val, &mut buf).ok();
            let ok = enc_len == Some(exp_len) && enc_len.and_then(|n| decode_varint(&buf[..n]).ok()) == Some((val, exp_len)) && enc_len.and_then(|n| decode_varint_minimal(&buf[..n]).ok()) == Some((val, exp_len));
            r.check(s, "quic_varint_boundary", ok, "varint boundary round-trip failed");
        }
        r.check(s, "quic_varint_non_minimal_2b", decode_varint(&[0x40, 0x00]) == Ok((0, 2)) && decode_varint_minimal(&[0x40, 0x00]).is_err(), "non-minimal 2B varint handling failed");
        r.check(s, "quic_varint_non_minimal_4b", decode_varint(&[0x80, 0x00, 0x00, 0x3f]) == Ok((63, 4)) && decode_varint_minimal(&[0x80, 0x00, 0x00, 0x3f]).is_err(), "non-minimal 4B varint handling failed");
        r.check(s, "quic_varint_truncated", decode_varint(&[0x40]).is_err() && decode_varint(&[0x80, 0x01]).is_err(), "truncated varint must fail");
        for &(n, ft) in &[("h3_reserved_h2_priority", 0x02u8), ("h3_reserved_h2_ping", 0x06), ("h3_reserved_h2_window_update", 0x08), ("h3_reserved_h2_continuation", 0x09)] {
            r.check(s, n, parse_h3_frame(&[ft, 0x00], 65_536).is_err(), "reserved H2 frame type must be rejected on H3");
        }
        let (mut h3_srv, mut sw, mut dw) = (H3Connection::new(H3Config::new()), Vec::new(), Vec::new());
        let _ = encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut sw);
        let _ = encode_h3_frame(&H3Frame::Data { payload: b"hi" }, &mut dw);
        r.check(s, "h3_ctrl_first_settings_ok", h3_srv.feed_control_frame(&sw).is_ok(), "initial SETTINGS on control stream failed");
        r.check(s, "h3_ctrl_dup_settings_rejected", h3_srv.feed_control_frame(&sw).is_err(), "duplicate SETTINGS on control stream must fail");
        r.check(s, "h3_ctrl_data_rejected", h3_srv.feed_control_frame(&dw).is_err(), "DATA on control stream must fail");
        r.check(s, "h3_req_settings_rejected", H3Connection::new_established(H3Config::new()).feed_request_frame(0, &sw, false).is_err(), "SETTINGS on request stream must fail");
        let (mut enc_stream, mut field_blk, mut qdec, mut qsc) = (Vec::new(), Vec::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
        QpackEncoder::new(4096, true).encode_field_section(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/qpack"), (b"x-custom", b"value-123")], &mut field_blk, Some(&mut enc_stream));
        r.check(s, "qpack_dyn_huffman_rt", qdec.feed_encoder_stream(&enc_stream).is_ok() && qdec.decode_field_section(&field_blk, &mut qsc, 65_536).is_ok() && validate_h3_request(&qsc, &sec_cfg).is_ok(), "QPACK dynamic+Huffman round-trip failed");
        r.check(s, "qpack_ric_exceeds_insert_count", QpackDecoder::new(4096, 0).decode_field_section(&[0x02, 0x00, 0x80], &mut qsc, 65_536).is_err(), "RIC > insert_count must fail when unblocked");
        r.check(s, "qpack_capacity_exceeds_max", QpackDecoder::new(64, 0).feed_encoder_stream(&[0x3f, 0xe1, 0x1f]).is_err(), "QPACK capacity > max must fail");
        r.check(s, "qpack_static_index_oob", QpackDecoder::new(4096, 0).decode_field_section(&[0x00, 0x00, 0xff, 0x40], &mut qsc, 65_536).is_err(), "OOB QPACK static index must fail");
        r.check(s, "qpack_dup_empty_table", QpackDecoder::new(4096, 0).feed_encoder_stream(&[0x00]).is_err(), "QPACK duplicate on empty table must fail");
        let bad_h3_reqs: &[(&str, HeaderList<'_>)] = &[
            ("h3_forbidden_connection", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"connection", b"close")]),
            ("h3_forbidden_te_chunked", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"transfer-encoding", b"chunked")]),
            ("h3_uppercase_hdr", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"X-Upper", b"1")]),
            ("h3_crlf_injection", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-a", b"ok\r\nX-Smug: 1")]),
        ];
        bad_h3_reqs.iter().for_each(|&(n, hs)| r.check(s, n, h3_decode_pairs(hs, &mut qsc) && validate_h3_request(&qsc, &sec_cfg).is_err(), "invalid H3 request must fail"));
        r.check(s, "h3_valid_resp", h3_decode_pairs(&[(b":status", b"200")], &mut qsc) && validate_h3_response(&qsc, &sec_cfg).is_ok(), "valid H3 response rejected");
        r.check(s, "h3_resp_not_trailer", validate_h3_trailers(&qsc, &sec_cfg).is_err(), "H3 response block must not validate as trailers");
        // Stateful multi-frame H3: HEADERS + DATA + trailers + control stream GOAWAY
        let (mut h3_m, mut h3_wire, mut h3_hb, mut h3_tb) = (H3Connection::new_established(H3Config::new()), Vec::new(), Vec::new(), Vec::new());
        QpackEncoder::new(0, false).encode_field_section(&[(b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/h3")], &mut h3_hb, None);
        QpackEncoder::new(0, false).encode_field_section(&[(b"x-digest", b"ok")], &mut h3_tb, None);
        let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_hb }, &mut h3_wire);
        let _ = encode_h3_frame(&H3Frame::Data { payload: b"body3" }, &mut h3_wire);
        let _ = encode_h3_frame(&H3Frame::Headers { encoded_field_section: &h3_tb }, &mut h3_wire);
        let (ev1, n1) = h3_m.feed_request_frame(0, &h3_wire, false).unwrap();
        let (ev2, n2) = h3_m.feed_request_frame(0, &h3_wire[n1..], false).unwrap();
        let (ev3, n3) = h3_m.feed_request_frame(0, &h3_wire[n1 + n2..], true).unwrap();
        r.check(s, "h3_stateful_headers_data_trailers", n1 + n2 + n3 == h3_wire.len() && matches!(ev1, marbhttp_h3::H3Event::RequestHeaders { .. }) && matches!(ev2, marbhttp_h3::H3Event::Data { data, .. } if data == b"body3") && matches!(ev3, marbhttp_h3::H3Event::Trailers { .. }), "stateful H3 HEADERS+DATA+trailers failed");
        let mut gw = Vec::new();
        let _ = encode_h3_frame(&H3Frame::GoAway { id: 0 }, &mut gw);
        r.check(s, "h3_stateful_ctrl_goaway_ok", h3_srv.feed_control_frame(&gw).is_ok(), "GOAWAY after SETTINGS on H3 control stream failed");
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
        let strict_rejects: &[(&str, &[u8])] = &[
            ("uri_backslash_confusion", b"http://evil.com\\@good.com/"), ("uri_space_in_path", b"/a b"), ("uri_nul_in_path", b"/a\x00b"), ("uri_cr_in_path", b"/a\rb"),
            ("uri_lf_in_path", b"/a\nb"), ("uri_empty", b""), ("uri_bad_port_overflow", b"http://example.com:99999/x"), ("uri_userinfo_double_at", b"http://a@b@c.com/"),
        ];
        strict_rejects.iter().for_each(|&(n, b)| r.check(s, n, parse_target_bytes(b).is_err(), "adversarial URI must be rejected in strict mode"));
        for &u in &[&b"/a/b/../c?k=%2F&v=%20"[..], b"/./a", b"http://[::1]:8080/path?q=1", b"https://example.com/a%20b"] {
            let st = parse_target_bytes(u);
            r.check(s, "uri_valid_monotonic", st.is_ok() && st == parse_target_with_browser(u, Span { off: 0, len: u.len() as u32 }, true), "strict/browser URI monotonicity violated");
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
            let ok = exp.map_or(h2p.is_none() && h3p.is_none(), |(u, i)| h2p == Some(StreamPriority { urgency: u, incremental: i }) && h3p == Some(H3Priority { urgency: u, incremental: i }));
            r.check(s, name, ok, "RFC 9651/9218 Priority parse mismatch");
            if let (Some(p2), Some(p3)) = (h2p, h3p) {
                let (mut b2, mut b3) = (Vec::new(), Vec::new());
                r.check(s, name, p2.encode(&mut b2).is_ok() && p3.encode(&mut b3).is_ok() && b2 == b3 && StreamPriority::try_parse(&b2) == Some(p2) && H3Priority::parse(&b3) == Some(p3), "RFC 9651/9218 Priority encode round-trip mismatch");
            }
        }
        r.check(s, "cc_empty_list_elements", parse_cache_control(b", , max-age=10, ").is_ok_and(|c| c.max_age == Some(10)), "empty list elements failed");
        r.check(s, "cc_escaped_quote_param", parse_cache_control(b"no-cache=\"X-Foo, \\\"Bar\\\"\", max-age=5").is_ok_and(|c| c.no_cache() && c.max_age == Some(5)), "escaped quoted-string failed");
        r.check(s, "cc_unterminated_quote_rejected", parse_cache_control(b"private=\"unterminated").is_err(), "unterminated quote must fail");
    }

    fn read_h2_tcp_frame(stream: &mut TcpStream, out: &mut Vec<u8>) -> Result<(), String> {
        out.clear();
        let mut hdr_bytes = [0u8; 9];
        stream.read_exact(&mut hdr_bytes).map_err(|e| e.to_string())?;
        let hdr = FrameHeader::decode(&hdr_bytes).map_err(|e| format!("{e:?}"))?;
        out.extend_from_slice(&hdr_bytes);
        let plen = hdr.length as usize;
        if plen > 0 {
            out.resize(9 + plen, 0);
            stream.read_exact(&mut out[9..]).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn run_loopback_tcp_conformance(r: &mut ConformanceReport) {
        let s = "loopback_tcp_h1_h2c";
        let Ok(h1_listener) = TcpListener::bind("127.0.0.1:0") else {
            r.check(s, "h1_bind_loopback", false, "failed to bind 127.0.0.1:0");
            return;
        };
        let h1_addr = h1_listener.local_addr().unwrap();
        let h1_srv = thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut st, _)) = h1_listener.accept() else { break };
                let _ = st.set_read_timeout(Some(Duration::from_secs(2)));
                let mut raw = Vec::new();
                if st.read_to_end(&mut raw).is_err() { continue; }
                let mut req = SpanReq::default();
                let resp = match span::parse_request_secure_default(&raw, &mut req) {
                    Ok(SecureStatus::Complete(out)) => {
                        let dec_res = SecureBodyDecoder::from_secure_outcome(&out, SecureBodyConfig::default()).ok().and_then(|mut dec| {
                            let (mut pos, mut blen) = (out.consumed, 0usize);
                            loop {
                                match dec.step(&raw[pos..]).ok()? {
                                    Step::Data { data, consumed } => { blen += data.len(); pos += consumed; }
                                    Step::End { .. } => return Some(blen),
                                    Step::Incomplete { .. } => return None,
                                }
                            }
                        });
                        match dec_res {
                            Some(n) => {
                                let body = format!("OK:{n}");
                                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
                            }
                            None => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD".to_vec(),
                        }
                    }
                    _ => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nBAD".to_vec(),
                };
                let _ = st.write_all(&resp);
            }
        });
        let h1_send = |req: &[u8]| -> Option<Vec<u8>> {
            let mut c = TcpStream::connect(h1_addr).ok()?;
            c.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
            c.write_all(req).ok()?;
            c.shutdown(Shutdown::Write).ok()?;
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).ok()?;
            Some(resp)
        };
        r.check(s, "h1_loopback_valid_get", h1_send(b"GET /v1 HTTP/1.1\r\nHost: localhost\r\n\r\n").is_some_and(|b| b.starts_with(b"HTTP/1.1 200 OK\r\n") && b.ends_with(b"OK:0")), "valid H1 GET failed over loopback TCP");
        r.check(s, "h1_loopback_chunked_post_trailers", h1_send(b"POST /v1 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nworld\r\n0\r\nX-Sig: ok\r\n\r\n").is_some_and(|b| b.starts_with(b"HTTP/1.1 200 OK\r\n") && b.ends_with(b"OK:5")), "chunked H1 POST with trailers failed over loopback TCP");
        r.check(s, "h1_loopback_reject_cl_te_smuggle", h1_send(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").is_some_and(|b| b.starts_with(b"HTTP/1.1 400 Bad Request\r\n")), "CL+TE smuggling must return 400 over loopback TCP");
        r.check(s, "h1_loopback_reject_obs_fold", h1_send(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-A: 1\r\n 2\r\n\r\n").is_some_and(|b| b.starts_with(b"HTTP/1.1 400 Bad Request\r\n")), "obs-fold must return 400 over loopback TCP");
        r.check(s, "h1_loopback_server_clean_exit", h1_srv.join().is_ok(), "H1 loopback server thread panicked");

        let Ok(h2_listener) = TcpListener::bind("127.0.0.1:0") else {
            r.check(s, "h2c_bind_loopback", false, "failed to bind 127.0.0.1:0 for h2c");
            return;
        };
        let h2_addr = h2_listener.local_addr().unwrap();
        let h2_srv = thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut st, _)) = h2_listener.accept() else { break };
                let _ = st.set_read_timeout(Some(Duration::from_secs(2)));
                let mut pref = [0u8; CLIENT_PREFACE.len()];
                if st.read_exact(&mut pref).is_err() { continue; }
                let mut conn = H2Connection::new(H2Config::new());
                if conn.feed_preface(&pref).is_err() { continue; }
                let mut out = Vec::new();
                if conn.send_local_settings(&mut out).is_err() || st.write_all(&out).is_err() { continue; }
                let (mut fbuf, mut bodies) = (Vec::new(), HashMap::<u32, Vec<u8>>::new());
                while read_h2_tcp_frame(&mut st, &mut fbuf).is_ok() {
                    out.clear();
                    match conn.feed_frame(&fbuf) {
                        Ok((H2Event::Settings { ack: false }, _)) => { let _ = conn.send_settings_ack(&mut out); }
                        Ok((H2Event::Ping { ack: false, opaque_data }, _)) => { let _ = conn.send_ping(opaque_data, true, &mut out); }
                        Ok((H2Event::RequestHeaders { stream_id, end_stream, .. }, _)) => {
                            bodies.insert(stream_id, Vec::new());
                            if end_stream {
                                let _ = conn.send_response(stream_id, &[(b":status", b"200")], false, &mut out);
                                let _ = conn.send_data(stream_id, b"pong", true, &mut out);
                                bodies.remove(&stream_id);
                            }
                        }
                        Ok((H2Event::Data { stream_id, data, end_stream }, _)) => {
                            if let Some(b) = bodies.get_mut(&stream_id) { b.extend_from_slice(data); }
                            if end_stream {
                                let payload = bodies.remove(&stream_id).unwrap_or_default();
                                let _ = conn.send_response(stream_id, &[(b":status", b"200")], false, &mut out);
                                let _ = conn.send_data(stream_id, &payload, true, &mut out);
                            }
                        }
                        Ok((H2Event::GoAway { .. }, _)) => break,
                        Ok(_) => {}
                        Err(_) => {
                            let _ = conn.send_goaway(0, ErrorCode::ProtocolError, b"bad_frame", &mut out);
                            let _ = st.write_all(&out);
                            break;
                        }
                    }
                    if !out.is_empty() && st.write_all(&out).is_err() { break; }
                }
            }
        });

        let h2_ok = (|| -> Result<(bool, bool, bool, bool), String> {
            let mut c = TcpStream::connect(h2_addr).map_err(|e| e.to_string())?;
            c.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
            let (mut cli, mut wire, mut rbuf) = (H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
            cli.write_client_preface(&mut wire).map_err(|e| format!("{e:?}"))?;
            cli.send_local_settings(&mut wire).map_err(|e| format!("{e:?}"))?;
            c.write_all(&wire).map_err(|e| e.to_string())?;
            read_h2_tcp_frame(&mut c, &mut rbuf)?;
            let got_srv_settings = matches!(cli.feed_frame(&rbuf), Ok((H2Event::Settings { ack: false }, _)));
            wire.clear();
            cli.send_settings_ack(&mut wire).map_err(|e| format!("{e:?}"))?;
            cli.send_ping(*b"rfc9113!", false, &mut wire).map_err(|e| format!("{e:?}"))?;
            let s1 = cli.send_request(&[(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", b"/ping")], true, &mut wire).map_err(|e| format!("{e:?}"))?;
            let s3 = cli.send_request(&[(b":method", b"POST"), (b":scheme", b"http"), (b":authority", b"localhost"), (b":path", b"/echo")], false, &mut wire).map_err(|e| format!("{e:?}"))?;
            cli.send_data(s3, b"rfc9113-loopback", true, &mut wire).map_err(|e| format!("{e:?}"))?;
            c.write_all(&wire).map_err(|e| e.to_string())?;
            let (mut ack_settings, mut ack_ping, mut got_get, mut got_post) = (false, false, false, false);
            while !(ack_settings && ack_ping && got_get && got_post) {
                read_h2_tcp_frame(&mut c, &mut rbuf)?;
                match cli.feed_frame(&rbuf).map_err(|e| format!("{e:?}"))?.0 {
                    H2Event::Settings { ack: true } => ack_settings = true,
                    H2Event::Ping { ack: true, opaque_data } if opaque_data == *b"rfc9113!" => ack_ping = true,
                    H2Event::Response { stream_id, head, .. } if (stream_id == s1 || stream_id == s3) && head.status == 200 => {}
                    H2Event::Data { stream_id, data, end_stream: true } if stream_id == s1 && data == b"pong" => got_get = true,
                    H2Event::Data { stream_id, data, end_stream: true } if stream_id == s3 && data == b"rfc9113-loopback" => got_post = true,
                    other => return Err(format!("unexpected h2 event: {other:?}")),
                }
            }
            wire.clear();
            cli.send_goaway(0, ErrorCode::NoError, &[], &mut wire).map_err(|e| format!("{e:?}"))?;
            c.write_all(&wire).map_err(|e| e.to_string())?;
            Ok((got_srv_settings && ack_settings, ack_ping, got_get, got_post))
        })();
        r.check(s, "h2c_loopback_preface_and_settings", h2_ok.as_ref().is_ok_and(|x| x.0), "h2c preface/SETTINGS handshake failed");
        r.check(s, "h2c_loopback_ping_ack", h2_ok.as_ref().is_ok_and(|x| x.1), "h2c PING/ACK failed");
        r.check(s, "h2c_loopback_get_headers_data", h2_ok.as_ref().is_ok_and(|x| x.2), "h2c GET HEADERS+DATA failed");
        r.check(s, "h2c_loopback_post_headers_data_echo", h2_ok.as_ref().is_ok_and(|x| x.3), "h2c POST HEADERS+DATA echo failed");

        let h2_bad_goaway = (|| -> Result<bool, String> {
            let mut c = TcpStream::connect(h2_addr).map_err(|e| e.to_string())?;
            c.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
            let (mut cli, mut wire, mut rbuf) = (H2Connection::new_client(H2Config::new()), Vec::new(), Vec::new());
            cli.write_client_preface(&mut wire).map_err(|e| format!("{e:?}"))?;
            cli.send_local_settings(&mut wire).map_err(|e| format!("{e:?}"))?;
            c.write_all(&wire).map_err(|e| e.to_string())?;
            read_h2_tcp_frame(&mut c, &mut rbuf)?;
            let _ = cli.feed_frame(&rbuf);
            read_h2_tcp_frame(&mut c, &mut rbuf)?;
            let _ = cli.feed_frame(&rbuf);
            let bad_data_stream_zero = [0x00u8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, b'x'];
            c.write_all(&bad_data_stream_zero).map_err(|e| e.to_string())?;
            read_h2_tcp_frame(&mut c, &mut rbuf)?;
            Ok(matches!(cli.feed_frame(&rbuf), Ok((H2Event::GoAway { error_code: ErrorCode::ProtocolError, .. }, _))))
        })();
        r.check(s, "h2c_loopback_invalid_data_stream_zero_goaway", h2_bad_goaway == Ok(true), "DATA on stream 0 must trigger GOAWAY(ProtocolError)");
        r.check(s, "h2c_loopback_server_clean_exit", h2_srv.join().is_ok(), "H2 loopback server thread panicked");
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ConformanceCli { help: bool, corpora_dir: Option<PathBuf> }

    fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ConformanceCli, String> {
        let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
        let (mut help, mut corpora_dir, mut i) = (false, None, 0);
        while i < args.len() {
            let a = args[i].as_str();
            let (fl, inl) = a.split_once('=').map_or((a, None), |(f, v)| (f, Some(v)));
            match fl {
                "-h" | "--help" if inl.is_none() => help = true,
                "--corpora-dir" => {
                    let v = match inl {
                        Some(v) => v,
                        None => {
                            i += 1;
                            args.get(i).map(String::as_str).ok_or("--corpora-dir requires a path")?
                        }
                    };
                    if v.is_empty() { return Err("--corpora-dir cannot be empty".into()); }
                    corpora_dir = Some(PathBuf::from(v));
                }
                _ => return Err(format!("unknown argument '{a}'")),
            }
            i += 1;
        }
        Ok(ConformanceCli { help, corpora_dir })
    }

    #[derive(Debug)]
    enum JVal { Null, Bool, Num(i64), Str(String), Arr(Vec<JVal>), Obj(Vec<(String, JVal)>) }
    impl JVal {
        fn as_str(&self) -> Option<&str> { match self { Self::Str(s) => Some(s.as_str()), _ => None } }
        fn as_arr(&self) -> Option<&[JVal]> { match self { Self::Arr(a) => Some(a.as_slice()), _ => None } }
        fn as_obj(&self) -> Option<&[(String, JVal)]> { match self { Self::Obj(o) => Some(o.as_slice()), _ => None } }
        fn get(&self, key: &str) -> Option<&JVal> { self.as_obj()?.iter().find(|(k, _)| k == key).map(|(_, v)| v) }
    }
    struct JParser<'a>(&'a [u8], usize);
    impl<'a> JParser<'a> {
        fn skip_ws(&mut self) { while self.1 < self.0.len() && matches!(self.0[self.1], b' ' | b'\t' | b'\r' | b'\n') { self.1 += 1; } }
        fn peek(&mut self) -> Option<u8> { self.skip_ws(); self.0.get(self.1).copied() }
        fn parse_hex4(&mut self) -> Result<u16, String> {
            let s = self.0.get(self.1..self.1 + 4).ok_or("eof in \\u")?;
            self.1 += 4;
            let st = std::str::from_utf8(s).map_err(|_| "bad utf8 in \\u")?;
            u16::from_str_radix(st, 16).map_err(|_| "bad hex in \\u".into())
        }
        fn parse_str(&mut self) -> Result<String, String> {
            self.skip_ws();
            if self.0.get(self.1) != Some(&b'"') { return Err("expected '\"'".into()); }
            self.1 += 1;
            let mut out = String::new();
            while self.1 < self.0.len() {
                let start = self.1;
                while self.1 < self.0.len() && !matches!(self.0[self.1], b'"' | b'\\') { self.1 += 1; }
                if self.1 > start {
                    out.push_str(std::str::from_utf8(&self.0[start..self.1]).map_err(|_| "invalid utf8 in json string")?);
                }
                if self.1 >= self.0.len() { return Err("unterminated string".into()); }
                let b = self.0[self.1];
                self.1 += 1;
                if b == b'"' { return Ok(out); }
                let esc = *self.0.get(self.1).ok_or("eof in escape")?;
                self.1 += 1;
                match esc {
                    b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'), b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'), b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1) && self.0.get(self.1..self.1 + 2) == Some(b"\\u") {
                            self.1 += 2;
                            let u2 = self.parse_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&u2) {
                                let cp = 0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            } else { out.push('\u{FFFD}'); }
                        } else {
                            out.push(char::from_u32(u1 as u32).unwrap_or('\u{FFFD}'));
                        }
                    }
                    _ => return Err("bad escape".into()),
                }
            }
            Err("unterminated string".into())
        }
        fn parse_val(&mut self) -> Result<JVal, String> {
            match self.peek().ok_or("unexpected eof")? {
                b'"' => self.parse_str().map(JVal::Str),
                b'{' => {
                    self.1 += 1;
                    let mut map = Vec::new();
                    if self.peek() == Some(b'}') { self.1 += 1; return Ok(JVal::Obj(map)); }
                    loop {
                        let k = self.parse_str()?;
                        if self.peek() != Some(b':') { return Err("expected ':'".into()); }
                        self.1 += 1;
                        let v = self.parse_val()?;
                        map.push((k, v));
                        match self.peek() { Some(b',') => self.1 += 1, Some(b'}') => { self.1 += 1; return Ok(JVal::Obj(map)); } _ => return Err("expected ',' or '}'".into()) }
                    }
                }
                b'[' => {
                    self.1 += 1;
                    let mut arr = Vec::new();
                    if self.peek() == Some(b']') { self.1 += 1; return Ok(JVal::Arr(arr)); }
                    loop {
                        arr.push(self.parse_val()?);
                        match self.peek() { Some(b',') => self.1 += 1, Some(b']') => { self.1 += 1; return Ok(JVal::Arr(arr)); } _ => return Err("expected ',' or ']'".into()) }
                    }
                }
                b't' if self.0.get(self.1..self.1 + 4) == Some(b"true") => { self.1 += 4; Ok(JVal::Bool) }
                b'f' if self.0.get(self.1..self.1 + 5) == Some(b"false") => { self.1 += 5; Ok(JVal::Bool) }
                b'n' if self.0.get(self.1..self.1 + 4) == Some(b"null") => { self.1 += 4; Ok(JVal::Null) }
                b'-' | b'0'..=b'9' => {
                    let st = self.1;
                    while self.1 < self.0.len() && matches!(self.0[self.1], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') { self.1 += 1; }
                    let n = std::str::from_utf8(&self.0[st..self.1]).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
                    Ok(JVal::Num(n))
                }
                c => Err(format!("unexpected json byte 0x{c:02x}")),
            }
        }
    }
    fn parse_json_bytes(raw: &[u8]) -> Result<JVal, String> { JParser(raw, 0).parse_val() }
    fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
        let b = s.as_bytes();
        if !b.len().is_multiple_of(2) { return Err("odd hex length".into()); }
        let nib = |c: u8| -> Result<u8, String> { match c { b'0'..=b'9' => Ok(c - b'0'), b'a'..=b'f' => Ok(c - b'a' + 10), b'A'..=b'F' => Ok(c - b'A' + 10), _ => Err("invalid hex digit".into()) } };
        let mut out = Vec::with_capacity(b.len() / 2);
        for pair in b.as_chunks::<2>().0 { out.push((nib(pair[0])? << 4) | nib(pair[1])?); }
        Ok(out)
    }

    fn run_hpack_test_case_corpus(r: &mut ConformanceReport, root: &Path) {
        let s = "corpora_hpack_test_case";
        let Ok(entries) = fs::read_dir(root) else { return };
        let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        dirs.sort();
        let (mut stories, mut cases_ok) = (0usize, 0usize);
        for d in dirs {
            let name = d.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, ".git" | "raw-data" | "util") { continue; }
            let Ok(files) = fs::read_dir(&d) else { continue };
            let mut story_files: Vec<PathBuf> = files.flatten().map(|e| e.path()).filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json")).collect();
            story_files.sort();
            for sf in story_files {
                let Ok(raw) = fs::read(&sf) else { continue };
                let Ok(val) = parse_json_bytes(&raw) else { continue };
                let Some(cases) = val.get("cases").and_then(JVal::as_arr) else { continue };
                stories += 1;
                let mut dec = HpackDecoder::default();
                let mut sc = HeaderBlockScratch::new();
                let mut story_ok = true;
                for c in cases {
                    if let Some(JVal::Num(sz)) = c.get("header_table_size") {
                        if *sz >= 0 { dec.set_protocol_max_table_size(*sz as usize); }
                    }
                    let Some(wire_hex) = c.get("wire").and_then(JVal::as_str) else { continue };
                    let Some(hdrs) = c.get("headers").and_then(JVal::as_arr) else { continue };
                    let Ok(wire) = decode_hex(wire_hex) else { story_ok = false; break; };
                    let mut exp: Vec<(&[u8], &[u8])> = Vec::with_capacity(hdrs.len());
                    for h in hdrs {
                        if let Some([(k, JVal::Str(v))]) = h.as_obj() { exp.push((k.as_bytes(), v.as_bytes())); }
                    }
                    if dec.decode_into(&wire, &mut sc, 1_048_576).is_err() || sc.iter().collect::<Vec<_>>() != exp {
                        story_ok = false;
                        break;
                    }
                    cases_ok += 1;
                }
                let label = format!("{name}/{}", sf.file_name().and_then(|n| n.to_str()).unwrap_or("story"));
                r.check(s, &label, story_ok, "HPACK upstream story decode mismatch");
            }
        }
        if stories > 0 { println!("  [corpora] hpack-test-case: stories={stories} cases={cases_ok}"); }
    }

    fn run_structured_fields_corpus(r: &mut ConformanceReport, root: &Path) {
        let s = "corpora_structured_fields";
        let mut checked = 0usize;
        for fname in ["dictionary.json", "param-dict.json"] {
            let p = root.join(fname);
            let Ok(raw) = fs::read(&p) else { continue };
            let Ok(val) = parse_json_bytes(&raw) else {
                r.check(s, fname, false, "failed to parse structured-field-tests JSON");
                continue;
            };
            let Some(arr) = val.as_arr() else { continue };
            let mut all_ok = true;
            for item in arr {
                let Some(raw_lines) = item.get("raw").and_then(JVal::as_arr) else { continue };
                let joined: Vec<&str> = raw_lines.iter().filter_map(JVal::as_str).collect();
                let wire = joined.join(", ");
                let (h2p, h3p) = (StreamPriority::try_parse(wire.as_bytes()), H3Priority::parse(wire.as_bytes()));
                if h2p.map(|p| (p.urgency, p.incremental)) != h3p.map(|p| (p.urgency, p.incremental)) {
                    all_ok = false;
                    break;
                }
                if let (Some(p2), Some(p3)) = (h2p, h3p) {
                    let (mut b2, mut b3) = (Vec::new(), Vec::new());
                    if p2.encode(&mut b2).is_err() || p3.encode(&mut b3).is_err() || b2 != b3 || StreamPriority::try_parse(&b2) != Some(p2) || H3Priority::parse(&b3) != Some(p3) {
                        all_ok = false;
                        break;
                    }
                }
                checked += 1;
            }
            r.check(s, fname, all_ok, "structured-field-tests H2/H3 Priority parity or round-trip failed");
        }
        if checked > 0 { println!("  [corpora] structured-field-tests: cases={checked}"); }
    }

    fn run_wpt_url_corpus(r: &mut ConformanceReport, path: &Path) {
        let s = "corpora_wpt_url";
        let Ok(raw) = fs::read(path) else { return };
        let Ok(val) = parse_json_bytes(&raw) else {
            r.check(s, "parse_urltestdata_json", false, "failed to parse WPT urltestdata.json");
            return;
        };
        let Some(arr) = val.as_arr() else { return };
        let (mut checked, mut all_ok) = (0usize, true);
        for item in arr {
            let Some(input) = item.get("input").and_then(JVal::as_str) else { continue };
            let b = input.as_bytes();
            let fast = parse_target_bytes(b);
            let sec = marbhttp_header_secure::uri::parse_target_bytes(b);
            if fast != sec { all_ok = false; break; }
            if let Ok(len) = u32::try_from(b.len()) {
                let br = parse_target_with_browser(b, Span { off: 0, len }, true);
                if fast.is_ok() && br != fast { all_ok = false; break; }
            }
            if parse_authority_bytes(b) != marbhttp_header_secure::uri::parse_authority_bytes(b) { all_ok = false; break; }
            checked += 1;
        }
        r.check(s, "wpt_urltestdata_parity", checked > 0 && all_ok, "WPT urltestdata.json URI fast/secure parity or monotonicity failed");
        if checked > 0 { println!("  [corpora] wpt-url: cases={checked}"); }
    }

    fn run_qifs_corpus(r: &mut ConformanceReport, root: &Path) {
        let s = "corpora_qifs";
        let qifs_dir = if root.join("qifs").is_dir() { root.join("qifs") } else { root.to_path_buf() };
        let Ok(entries) = fs::read_dir(&qifs_dir) else { return };
        let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.extension().and_then(|x| x.to_str()) == Some("qif")).collect();
        files.sort();
        let (mut blocks_ok, mut files_ok) = (0usize, 0usize);
        for f in files {
            let Ok(text) = fs::read_to_string(&f) else { continue };
            let (mut enc, mut dec, mut sc) = (QpackEncoder::new(4096, true), QpackDecoder::new(4096, 0), QpackScratch::new());
            let (mut enc_stream, mut blk_buf) = (Vec::new(), Vec::new());
            let mut cur: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut file_ok = true;
            let mut flush = |pairs: &mut Vec<(Vec<u8>, Vec<u8>)>| -> bool {
                if pairs.is_empty() { return true; }
                let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                enc_stream.clear();
                blk_buf.clear();
                enc.encode_field_section(&refs, &mut blk_buf, Some(&mut enc_stream));
                if (!enc_stream.is_empty() && dec.feed_encoder_stream(&enc_stream).is_err()) || dec.decode_field_section(&blk_buf, &mut sc, 1_048_576).is_err() {
                    pairs.clear();
                    return false;
                }
                let buf = sc.buffer();
                let got: Vec<(&[u8], &[u8])> = sc.headers().iter().map(|h| (h.name.as_slice(buf), h.value.as_slice(buf))).collect();
                let eq = got == refs;
                pairs.clear();
                eq
            };
            for line in text.lines() {
                let trimmed = line.trim_end_matches('\r');
                if trimmed.is_empty() {
                    if !flush(&mut cur) { file_ok = false; break; }
                    blocks_ok += 1;
                } else if trimmed.starts_with('#') {
                    continue;
                } else if let Some((k, v)) = trimmed.split_once('\t') {
                    cur.push((k.as_bytes().to_vec(), v.as_bytes().to_vec()));
                }
            }
            if file_ok && !cur.is_empty() {
                if flush(&mut cur) { blocks_ok += 1; } else { file_ok = false; }
            }
            files_ok += 1;
            let label = f.file_name().and_then(|n| n.to_str()).unwrap_or("qif");
            r.check(s, label, file_ok, "QPACK QIF dynamic round-trip mismatch");
        }
        if files_ok > 0 { println!("  [corpora] qifs: files={files_ok} blocks={blocks_ok}"); }
    }

    fn extract_py_byte_literals(src: &str) -> Vec<Vec<u8>> {
        let (bytes, mut i, mut out) = (src.as_bytes(), 0usize, Vec::new());
        while i + 2 < bytes.len() {
            if bytes[i] == b'b' && bytes[i + 1] == b'"' && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
                i += 2;
                let mut cur = Vec::new();
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        match bytes[i] {
                            b'r' => cur.push(b'\r'), b'n' => cur.push(b'\n'), b't' => cur.push(b'\t'), b'\\' => cur.push(b'\\'), b'"' => cur.push(b'"'),
                            b'x' if i + 2 < bytes.len() => {
                                if let Ok(v) = u8::from_str_radix(&src[i + 1..i + 3], 16) { cur.push(v); i += 2; }
                            }
                            other => cur.push(other),
                        }
                    } else {
                        cur.push(bytes[i]);
                    }
                    i += 1;
                }
                if cur.windows(7).any(|w| w == b"HTTP/1.") { out.push(cur); }
            }
            i += 1;
        }
        out
    }

    fn run_http_garden_corpus(r: &mut ConformanceReport, root: &Path) {
        let s = "corpora_http_garden";
        let mut vectors = Vec::new();
        for rel in ["tools/probe_quirks.py", "tools/mutations.py"] {
            if let Ok(src) = fs::read_to_string(root.join(rel)) { vectors.extend(extract_py_byte_literals(&src)); }
        }
        if let Ok(entries) = fs::read_dir(root) {
            for e in entries.flatten() {
                let p = e.path();
                if matches!(p.extension().and_then(|x| x.to_str()), Some("raw" | "http")) {
                    if let Ok(raw) = fs::read(&p) { vectors.push(raw); }
                }
            }
        }
        if vectors.is_empty() { return; }
        let mut all_ok = true;
        for v in &vectors {
            let mut sp_req = SpanReq::default();
            let sp_res = span::parse_request(v, &mut sp_req);
            let mut sec_req = SpanReq::default();
            if let Ok(SecureStatus::Complete(o)) = span::parse_request_secure_default(v, &mut sec_req) {
                if !matches!(sp_res, Ok(c) if c == o.consumed && sp_req.count == o.header_count) {
                    all_ok = false;
                    break;
                }
            }
        }
        r.check(s, "http_garden_monotonic_security", all_ok, "HTTP Garden vector violated span/secure monotonicity");
        println!("  [corpora] http-garden: vectors={}", vectors.len());
    }

    fn run_official_corpora(r: &mut ConformanceReport, dir: &Path) {
        if !dir.is_dir() {
            r.check("external_corpora", "corpora_dir_exists", false, &format!("corpora directory not found: {}", dir.display()));
            return;
        }
        let hpack_dir = dir.join("hpack-test-case");
        if hpack_dir.is_dir() { run_hpack_test_case_corpus(r, &hpack_dir); }
        let sf_dir = dir.join("structured-field-tests");
        if sf_dir.is_dir() { run_structured_fields_corpus(r, &sf_dir); }
        let wpt_file = dir.join("wpt-url").join("urltestdata.json");
        if wpt_file.is_file() { run_wpt_url_corpus(r, &wpt_file); }
        let qifs_dir = dir.join("qifs");
        if qifs_dir.is_dir() { run_qifs_corpus(r, &qifs_dir); }
        let garden_dir = dir.join("http-garden");
        if garden_dir.is_dir() { run_http_garden_corpus(r, &garden_dir); }
    }

    fn run_all_conformance(corpora_dir: Option<&Path>) -> ConformanceReport {
        let mut r = ConformanceReport::default();
        run_rfc9110_9111_9112_h1spec(&mut r); run_rfc9113_h2spec_hpack(&mut r); run_rfc9114_h3spec_qpack(&mut r); run_rfc3986_uri_authority(&mut r); run_rfc9651_structured_fields(&mut r); run_loopback_tcp_conformance(&mut r);
        if let Some(dir) = corpora_dir { run_official_corpora(&mut r, dir); }
        println!("rfc_conformance passed={} failed={}", r.passed, r.failed);
        r
    }
    fn main() -> ExitCode {
        let cli = parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg);
        if cli.help {
            println!(
                "Usage: rfc_conformance [OPTIONS]\n\n\
                 Options:\n\
                   --corpora-dir <path>   Run optional official upstream corpora cached at <path> (or set MH_CORPORA_DIR).\n\
                   -h, --help             Print this help message and exit."
            );
            return ExitCode::SUCCESS;
        }
        let corpora = cli.corpora_dir.or_else(|| std::env::var_os("MH_CORPORA_DIR").filter(|v| !v.is_empty()).map(PathBuf::from));
        run_all_conformance(corpora.as_deref()).exit_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc_conformance_all_vectors_pass() {
        let r = run_all_conformance(None);
        assert!(r.passed >= 80, "expected >= 80 conformance checks, got {}", r.passed);
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "conformance failures: {r:?}");
        assert_eq!(parse_cli(["--help"]).unwrap(), ConformanceCli { help: true, corpora_dir: None });
        assert_eq!(parse_cli(["-h"]).unwrap(), ConformanceCli { help: true, corpora_dir: None });
        assert_eq!(parse_cli::<[&str; 0], _>([]).unwrap(), ConformanceCli { help: false, corpora_dir: None });
        assert_eq!(parse_cli(["--corpora-dir", "/tmp/c"]).unwrap(), ConformanceCli { help: false, corpora_dir: Some(PathBuf::from("/tmp/c")) });
        assert_eq!(parse_cli(["--corpora-dir=/tmp/c2"]).unwrap(), ConformanceCli { help: false, corpora_dir: Some(PathBuf::from("/tmp/c2")) });
        for bad in [&["--unknown"][..], &["--corpora-dir"], &["--corpora-dir="], &["--help=1"]] {
            assert!(parse_cli(bad.iter().copied()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rfc_conformance_runs_synthetic_official_corpora_offline() {
        let dir = std::env::temp_dir().join(format!("marb_corpora_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("hpack-test-case/nghttp2")).unwrap();
        fs::write(dir.join("hpack-test-case/nghttp2/story_00.json"), r#"{"cases":[{"seqno":0,"wire":"828684","headers":[{":method":"GET"},{":scheme":"http"},{":path":"/"}]}]}"#).unwrap();
        fs::create_dir_all(dir.join("structured-field-tests")).unwrap();
        fs::write(dir.join("structured-field-tests/dictionary.json"), r#"[{"name":"prio","raw":["u=1, i"]},{"name":"empty","raw":[""]}]"#).unwrap();
        fs::create_dir_all(dir.join("wpt-url")).unwrap();
        fs::write(dir.join("wpt-url/urltestdata.json"), r#"["comment",{"input":"https://example.com:8443/v1?a=1"},{"input":"http://evil.com\\@good.com/"}]"#).unwrap();
        fs::create_dir_all(dir.join("qifs/qifs")).unwrap();
        fs::write(dir.join("qifs/qifs/sample.qif"), "# comment\n:method\tGET\n:scheme\thttps\n:path\t/\n\n:method\tPOST\n:path\t/v1\n").unwrap();
        fs::create_dir_all(dir.join("http-garden/tools")).unwrap();
        fs::write(
            dir.join("http-garden/tools/probe_quirks.py"),
            "V = [b\"GET / HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n\", b\"POST / HTTP/1.1\\r\\nHost: a\\r\\nContent-Length: 5\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n\"]\n",
        )
        .unwrap();
        let mut r = ConformanceReport::default();
        run_official_corpora(&mut r, &dir);
        assert!(r.passed >= 5 && !r.has_failures(), "synthetic corpora failed: {r:?}");
        let mut missing = ConformanceReport::default();
        run_official_corpora(&mut missing, &dir.join("nonexistent"));
        assert!(missing.has_failures());
        let _ = fs::remove_dir_all(&dir);
    }
}
