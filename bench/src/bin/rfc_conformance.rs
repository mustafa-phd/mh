use std::process::ExitCode;

use bench::{die_arg, DiffReport};
use marbhttp_body::{decode_chunked_with_trailers, BodyConfig};
use marbhttp_body_secure::{decode_secure_chunked_with_trailers, SecureBodyConfig};
use marbhttp_h2::{
    encode_frame, huffman_decode, huffman_encode, parse_frame, validate_h2_request, validate_h2_response, validate_h2_trailers, Frame, FrameHeader, FrameType, H2Config, H2Connection, HeaderBlockScratch, HpackDecoder,
    HpackEncoder, StreamPriority, CLIENT_PREFACE, MIN_MAX_FRAME_SIZE,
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

type HeaderList<'a> = &'a [(&'a [u8], &'a [u8])];
type PrioCase<'a> = (&'a str, &'a [u8], Option<(u8, bool)>);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ConformanceReport {
    passed: usize,
    failed: usize,
}

impl ConformanceReport {
    fn check(&mut self, suite: &str, name: &str, cond: bool, detail: &str) {
        if cond {
            self.passed += 1;
        } else {
            self.failed += 1;
            eprintln!("[FAIL] {suite}::{name}: {detail}");
        }
    }
}

impl DiffReport for ConformanceReport {
    fn has_failures(&self) -> bool {
        self.failed > 0
    }
}

fn h1_req_secure_ok(raw: &[u8]) -> bool {
    let mut req = SpanReq::default();
    matches!(span::parse_request_secure_default(raw, &mut req), Ok(SecureStatus::Complete(_)))
}

fn h1_resp_secure_ok(raw: &[u8]) -> bool {
    let mut resp = SpanResp::default();
    matches!(span::parse_response_secure_default(raw, &mut resp), Ok(SecureResponseStatus::Complete(_)))
}

fn run_rfc9110_9111_9112_h1spec(r: &mut ConformanceReport) {
    let s = "rfc9110_9111_9112";

    // Valid baseline request & response
    r.check(s, "valid_get_11", h1_req_secure_ok(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"), "valid GET rejected");
    r.check(s, "valid_resp_200", h1_resp_secure_ok(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), "valid 200 rejected");

    // Obs-fold rejection (RFC 9112 §5.2)
    let obs_fold_cases: &[(&str, &[u8])] = &[
        ("obs_fold_sp", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n 2\r\n\r\n"),
        ("obs_fold_htab", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n\t2\r\n\r\n"),
        ("obs_fold_cl", b"POST / HTTP/1.1\r\nHost: example.com\r\n Content-Length: 5\r\n\r\n"),
    ];
    for &(name, raw) in obs_fold_cases {
        r.check(s, name, !h1_req_secure_ok(raw), "obs-fold must be rejected");
    }
    let obs_resp = b"HTTP/1.1 200 OK\r\nX-A: 1\r\n 2\r\n\r\n";
    r.check(s, "obs_fold_resp", !h1_resp_secure_ok(obs_resp), "obs-fold response must be rejected");
    if let Ok((head, _)) = lazy::parse_head(b"GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n") {
        r.check(s, "lazy_detects_obs_fold", lazy::has_folded_line(b"GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n", &head), "lazy must detect folded line");
    }

    // Bare CR / Bare LF rejection (RFC 9112 §2.2)
    let line_ending_cases: &[(&str, &[u8])] = &[
        ("bare_lf_req_line", b"GET / HTTP/1.1\nHost: example.com\r\n\r\n"),
        ("bare_lf_headers", b"GET / HTTP/1.1\r\nHost: example.com\n\n"),
        ("bare_cr_req_line", b"GET / HTTP/1.1\rHost: example.com\r\n\r\n"),
        ("bare_cr_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: foo\rbar\r\n\r\n"),
        ("nul_in_name", b"GET / HTTP/1.1\r\nHo\x00st: example.com\r\n\r\n"),
        ("nul_in_val", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: a\x00b\r\n\r\n"),
        ("space_before_colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A : 1\r\n\r\n"),
        ("tab_before_colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A\t: 1\r\n\r\n"),
    ];
    for &(name, raw) in line_ending_cases {
        r.check(s, name, !h1_req_secure_ok(raw), "malformed line/CTL must be rejected");
    }

    // Duplicate/conflicting Content-Length & Transfer-Encoding (RFC 9112 §6.3)
    let framing_smuggle_cases: &[(&str, &[u8])] = &[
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
    for &(name, raw) in framing_smuggle_cases {
        r.check(s, name, !h1_req_secure_ok(raw), "ambiguous framing must be rejected");
    }

    // Chunked encoding: chunk-ext, overflow, forbidden trailers (RFC 9112 §7.1)
    let bcfg = BodyConfig::default();
    let scfg = SecureBodyConfig::default();
    let mut out = Vec::new();
    let ok_ext = decode_chunked_with_trailers(b"5;ext=1;q=\"a\\\"b\"\r\nhello\r\n0\r\n\r\n", &bcfg, |c| out.extend_from_slice(c));
    r.check(s, "chunk_ext_valid", ok_ext.is_ok() && out == b"hello", "valid chunk-ext failed");

    let bad_chunks: &[(&str, &[u8])] = &[
        ("chunk_overflow_17hex", b"10000000000000000\r\n\r\n"),
        ("chunk_u64_max", b"ffffffffffffffff\r\n\r\n"),
        ("chunk_ext_unterminated_quote", b"4;a=\"unterminated\r\nWiki\r\n0\r\n\r\n"),
        ("chunk_ext_ctl_in_quote", b"4;a=\"\x00\"\r\nWiki\r\n0\r\n\r\n"),
        ("chunk_bare_lf", b"5\nhello\n0\n\n"),
        ("chunk_plus_size", b"+5\r\nhello\r\n0\r\n\r\n"),
        ("chunk_forbidden_trailer_cl", b"0\r\nContent-Length: 5\r\n\r\n"),
        ("chunk_forbidden_trailer_te", b"0\r\nTransfer-Encoding: chunked\r\n\r\n"),
        ("chunk_forbidden_trailer_host", b"0\r\nHost: evil.com\r\n\r\n"),
    ];
    for &(name, raw) in bad_chunks {
        let res = decode_secure_chunked_with_trailers(raw, &scfg, |_| {});
        r.check(s, name, res.is_err(), "malformed/forbidden chunk must be rejected");
    }

    // Cache-Control (RFC 9111 §5.2)
    let cc = parse_cache_control(b"public, max-age=3600, s-maxage=60, stale-while-revalidate=30, immutable, must-revalidate").ok();
    r.check(
        s,
        "cc_valid_directives",
        cc.is_some_and(|c| c.public() && c.immutable() && c.must_revalidate() && c.max_age == Some(3600) && c.s_maxage == Some(60) && c.stale_while_revalidate == Some(30)),
        "valid Cache-Control parse failed",
    );
    r.check(s, "cc_quoted_private", parse_cache_control(b"private=\"Set-Cookie, Authorization\", no-store").is_ok(), "quoted Cache-Control failed");
    r.check(s, "cc_invalid_neg_age_ignored", parse_cache_control(b"max-age=-1").is_ok_and(|c| c.max_age.is_none()), "negative max-age must be ignored per RFC 9111");
    r.check(s, "cc_invalid_alpha_age_ignored", parse_cache_control(b"max-age=abc").is_ok_and(|c| c.max_age.is_none()), "non-numeric max-age must be ignored per RFC 9111");
    r.check(s, "cc_empty_value_rejected", parse_cache_control(b"max-age=").is_err(), "empty directive value must fail");

    // Range / Content-Range / If-Range / ETag (RFC 9110 §14, §13)
    let mut specs = [ByteRangeSpec::From(0); 8];
    let rn = parse_byte_ranges_into(b"bytes=0-499, 500-999, -200, 9000-", &mut specs);
    r.check(s, "range_valid_multi", rn == Ok(4), "valid multi-range failed");
    r.check(s, "range_invalid_rev", parse_byte_ranges_into(b"bytes=10-5", &mut specs).is_err(), "reversed range must fail");
    let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 8];
    let zero_suf_unsat = parse_byte_ranges_into(b"bytes=-0", &mut specs) == Ok(1) && specs[0] == ByteRangeSpec::Suffix(0) && resolve_byte_ranges(&specs[..1], 1000, &mut resolved) == Ok(0);
    r.check(s, "range_zero_suffix_unsat", zero_suf_unsat, "bytes=-0 must be unsatisfiable per RFC 9110");
    r.check(s, "range_invalid_overflow", parse_byte_ranges_into(b"bytes=18446744073709551616-0", &mut specs).is_err(), "overflow range must fail");
    r.check(s, "content_range_valid", parse_content_range(b"bytes 0-499/1234") == Ok(ContentRange::Bytes { start: 0, end: 499, complete_len: Some(1234) }), "valid Content-Range failed");
    r.check(s, "content_range_unsat", parse_content_range(b"bytes */1234") == Ok(ContentRange::Unsatisfied { complete_len: 1234 }), "unsatisfied Content-Range failed");
    r.check(s, "content_range_bad_bounds", parse_content_range(b"bytes 500-400/1234").is_err(), "inverted Content-Range must fail");
    r.check(s, "if_range_strong_etag", matches!(parse_if_range(b"\"abc\""), Ok(IfRange::EntityTag(b"\"abc\""))), "strong If-Range ETag failed");
    r.check(s, "if_range_weak_etag_rejected", parse_if_range(b"W/\"abc\"").is_err(), "weak ETag in If-Range must be rejected");
    r.check(s, "if_range_http_date", matches!(parse_if_range(b"Wed, 21 Oct 2015 07:28:00 GMT"), Ok(IfRange::HttpDate(_))), "HTTP-date If-Range failed");

    let strong = parse_etag(b"\"v1\"").ok();
    let weak = parse_etag(b"W/\"v1\"").ok();
    r.check(s, "etag_strong_weak_semantics", strong.is_some_and(|st| weak.is_some_and(|wk| st.weak_eq(&wk) && !st.strong_eq(&wk) && st.strong_eq(&st) && !wk.strong_eq(&wk))), "ETag comparison semantics mismatch");
    r.check(s, "if_match_rejects_weak", strong.is_some_and(|st| if_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-Match must use strong comparison");
    r.check(s, "if_none_match_uses_weak", strong.is_some_and(|st| if_none_match(b"W/\"v1\"", Some(&st)) == Ok(false)), "If-None-Match must use weak comparison");
    r.check(s, "http_date_leap_valid", parse_http_date(b"Thu, 29 Feb 2024 12:00:00 GMT").is_ok(), "leap day 2024 failed");
    r.check(s, "http_date_nonleap_invalid", parse_http_date(b"Wed, 29 Feb 2023 12:00:00 GMT").is_err(), "invalid non-leap day accepted");
}

fn h2_encode_headers_block(pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = HpackEncoder::new(0);
    let mut out = Vec::new();
    enc.encode_into(pairs, &mut out);
    out
}

fn run_rfc9113_h2spec_hpack(r: &mut ConformanceReport) {
    let s = "rfc9113_h2spec_hpack";
    let sec_cfg = SecureConfig::new();

    // RFC 7541 Appendix C.2.1: Literal Header Field with Indexing (custom-key: custom-header)
    let c21: &[u8] = &[0x40, 0x0a, b'c', b'u', b's', b't', b'o', b'm', b'-', b'k', b'e', b'y', 0x0d, b'c', b'u', b's', b't', b'o', b'm', b'-', b'h', b'e', b'a', b'd', b'e', b'r'];
    let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
    let ok_c21 = dec.decode_into(c21, &mut sc, 65_536).is_ok() && sc.iter().collect::<Vec<_>>() == vec![(&b"custom-key"[..], &b"custom-header"[..])];
    r.check(s, "hpack_rfc7541_c2_1", ok_c21, "RFC 7541 C.2.1 decode failed");

    // RFC 7541 Appendix C.4.1: Huffman-encoded request (:method GET, :scheme http, :path /, :authority www.example.com)
    let c41: &[u8] = &[0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
    let mut hdec = HpackDecoder::default();
    let ok_c41 = hdec.decode_into(c41, &mut sc, 65_536).is_ok()
        && sc.iter().collect::<Vec<_>>() == vec![(&b":method"[..], &b"GET"[..]), (&b":scheme"[..], &b"http"[..]), (&b":path"[..], &b"/"[..]), (&b":authority"[..], &b"www.example.com"[..])];
    r.check(s, "hpack_rfc7541_c4_1_huffman", ok_c41, "RFC 7541 C.4.1 Huffman decode failed");

    // RFC 7541 Appendix C.4.2: Dynamic table reuse + Huffman cache-control: no-cache
    let c42: &[u8] = &[0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
    let ok_c42 = hdec.decode_into(c42, &mut sc, 65_536).is_ok()
        && sc.iter().collect::<Vec<_>>()
            == vec![(&b":method"[..], &b"GET"[..]), (&b":scheme"[..], &b"http"[..]), (&b":path"[..], &b"/"[..]), (&b":authority"[..], &b"www.example.com"[..]), (&b"cache-control"[..], &b"no-cache"[..])];
    r.check(s, "hpack_rfc7541_c4_2_dyn_huffman", ok_c42, "RFC 7541 C.4.2 dynamic+Huffman decode failed");

    // Huffman round-trip & malformed Huffman vectors
    let mut hbuf = Vec::new();
    let mut hout = Vec::new();
    let sample = b"Mozilla/5.0 (X11; Linux x86_64) marbhttp-conformance/1.0\t\x7e";
    huffman_encode(sample, &mut hbuf);
    r.check(s, "huffman_roundtrip", huffman_decode(&hbuf, &mut hout, 256).is_ok() && hout == sample, "Huffman round-trip failed");
    hout.clear();
    r.check(s, "huffman_bad_padding_zeros", huffman_decode(&[0x00], &mut hout, 64).is_err(), "non-1s Huffman padding must fail");
    hout.clear();
    r.check(s, "huffman_overlong_padding_8bits", huffman_decode(&[0xff], &mut hout, 64).is_err(), ">7-bit Huffman padding must fail");
    hout.clear();
    r.check(s, "huffman_eos_symbol", huffman_decode(&[0xff, 0xff, 0xff, 0xff], &mut hout, 64).is_err(), "EOS symbol in Huffman must fail");

    // Malformed HPACK: index 0, OOB dynamic index, overlong int, table-size-update after header, size > max
    let bad_hpack: &[(&str, &[u8])] = &[
        ("hpack_index_zero", &[0x80]),
        ("hpack_oob_dyn_index", &[0xbe]),
        ("hpack_overlong_int", &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]),
        ("hpack_tsu_after_header", &[0x82, 0x20]),
        ("hpack_tsu_exceeds_max", &[0x3f, 0xe2, 0x1f]),
    ];
    for &(name, raw) in bad_hpack {
        let mut d = HpackDecoder::default();
        r.check(s, name, d.decode_into(raw, &mut sc, 65_536).is_err(), "malformed HPACK must be rejected");
    }

    // h2spec RFC 9113 header validation vectors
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
    for &(name, hdrs) in invalid_h2_reqs {
        let blk = h2_encode_headers_block(hdrs);
        let mut d = HpackDecoder::default();
        let dec_ok = d.decode_into(&blk, &mut sc, 65_536).is_ok();
        r.check(s, name, dec_ok && validate_h2_request(&sc, &sec_cfg).is_err(), "invalid H2 request must be rejected");
    }

    // Valid te: trailers must pass
    let ok_te_blk = h2_encode_headers_block(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"te", b"trailers")]);
    let mut d = HpackDecoder::default();
    r.check(s, "h2_valid_te_trailers", d.decode_into(&ok_te_blk, &mut sc, 65_536).is_ok() && validate_h2_request(&sc, &sec_cfg).is_ok(), "valid te: trailers rejected");

    // Response & trailer validation
    let ok_resp_blk = h2_encode_headers_block(&[(b":status", b"200"), (b"content-length", b"0")]);
    r.check(s, "h2_valid_resp", d.decode_into(&ok_resp_blk, &mut sc, 65_536).is_ok() && validate_h2_response(&sc, &sec_cfg).is_ok(), "valid H2 response rejected");
    let bad_trl_blk = h2_encode_headers_block(&[(b":status", b"200"), (b"x-sig", b"abc")]);
    r.check(s, "h2_trailer_with_pseudo_rejected", d.decode_into(&bad_trl_blk, &mut sc, 65_536).is_ok() && validate_h2_trailers(&sc, &sec_cfg).is_err(), "pseudo-header in H2 trailer must be rejected");

    // h2spec frame & stream-state violations
    r.check(s, "h2_frame_oversize", parse_frame(&[0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01], MIN_MAX_FRAME_SIZE).is_err(), "oversized frame must fail");
    r.check(s, "h2_data_stream_zero", parse_frame(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, b'a'], MIN_MAX_FRAME_SIZE).is_err(), "DATA on stream 0 must fail");
    r.check(s, "h2_bad_padding", parse_frame(&[0x00, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00], MIN_MAX_FRAME_SIZE).is_err(), "pad_len >= payload must fail");
    r.check(s, "h2_settings_nonzero_stream", parse_frame(&[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x01], MIN_MAX_FRAME_SIZE).is_err(), "SETTINGS on stream != 0 must fail");
    r.check(s, "h2_settings_bad_len", parse_frame(&[0x00, 0x00, 0x05, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0], MIN_MAX_FRAME_SIZE).is_err(), "SETTINGS len % 6 != 0 must fail");
    r.check(s, "h2_ping_bad_len", parse_frame(&[0x00, 0x00, 0x07, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 7], MIN_MAX_FRAME_SIZE).is_err(), "PING len != 8 must fail");
    r.check(s, "h2_window_update_zero", parse_frame(&[0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0], MIN_MAX_FRAME_SIZE).is_err(), "WINDOW_UPDATE increment=0 must fail");

    // CONTINUATION interleaving violation (FRAMESHIFTER / h2spec §6.10)
    let mut conn = H2Connection::new(H2Config::new());
    let mut wire = Vec::new();
    let _ = conn.feed_preface(CLIENT_PREFACE);
    let _ = encode_frame(&Frame::Settings { ack: false, payload: &[] }, &mut wire);
    let _ = conn.feed_frame(&wire);
    wire.clear();
    let hdr_hdr = FrameHeader { length: 1, frame_type: FrameType::Headers, flags: 0, stream_id: 1 };
    let mut fh = [0u8; 9];
    let _ = hdr_hdr.encode(&mut fh);
    wire.extend_from_slice(&fh);
    wire.push(0x82); // :method GET, END_HEADERS=0
    let _ = conn.feed_frame(&wire);
    wire.clear();
    let _ = encode_frame(&Frame::Ping { ack: false, opaque_data: [0; 8] }, &mut wire);
    r.check(s, "h2_continuation_interleave_ping", conn.feed_frame(&wire).is_err(), "PING during CONTINUATION must fail");
}

fn run_rfc9114_h3spec_qpack(r: &mut ConformanceReport) {
    let s = "rfc9114_h3spec_qpack";
    let sec_cfg = SecureConfig::new();

    // QUIC varint boundaries & minimal encoding (RFC 9000 §16)
    let boundaries: &[(u64, usize)] = &[(0, 1), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), ((1u64 << 62) - 1, 8)];
    for &(val, exp_len) in boundaries {
        let mut buf = [0u8; 8];
        let enc_len = encode_varint(val, &mut buf).ok();
        let dec = enc_len.and_then(|n| decode_varint(&buf[..n]).ok());
        let min_dec = enc_len.and_then(|n| decode_varint_minimal(&buf[..n]).ok());
        r.check(s, "quic_varint_boundary", enc_len == Some(exp_len) && dec == Some((val, exp_len)) && min_dec == Some((val, exp_len)), "varint boundary round-trip failed");
    }
    r.check(s, "quic_varint_non_minimal_2b", decode_varint(&[0x40, 0x00]) == Ok((0, 2)) && decode_varint_minimal(&[0x40, 0x00]).is_err(), "non-minimal 2B varint handling failed");
    r.check(s, "quic_varint_non_minimal_4b", decode_varint(&[0x80, 0x00, 0x00, 0x3f]) == Ok((63, 4)) && decode_varint_minimal(&[0x80, 0x00, 0x00, 0x3f]).is_err(), "non-minimal 4B varint handling failed");
    r.check(s, "quic_varint_truncated", decode_varint(&[0x40]).is_err() && decode_varint(&[0x80, 0x01]).is_err(), "truncated varint must fail");

    // H3 reserved H2 frame types must be rejected (RFC 9114 §7.2.8)
    for &(name, frame_type) in &[("h3_reserved_h2_priority", 0x02u8), ("h3_reserved_h2_ping", 0x06u8), ("h3_reserved_h2_window_update", 0x08u8), ("h3_reserved_h2_continuation", 0x09u8)] {
        r.check(s, name, parse_h3_frame(&[frame_type, 0x00], 65_536).is_err(), "reserved H2 frame type must be rejected on H3");
    }

    // H3 control/request stream frame placement (RFC 9114 §7.2)
    let mut h3_srv = H3Connection::new(H3Config::new());
    let mut settings_wire = Vec::new();
    let _ = encode_h3_frame(&H3Frame::Settings { payload: &[] }, &mut settings_wire);
    r.check(s, "h3_ctrl_first_settings_ok", h3_srv.feed_control_frame(&settings_wire).is_ok(), "initial SETTINGS on control stream failed");
    r.check(s, "h3_ctrl_dup_settings_rejected", h3_srv.feed_control_frame(&settings_wire).is_err(), "duplicate SETTINGS on control stream must fail");

    let mut data_wire = Vec::new();
    let _ = encode_h3_frame(&H3Frame::Data { payload: b"hi" }, &mut data_wire);
    r.check(s, "h3_ctrl_data_rejected", h3_srv.feed_control_frame(&data_wire).is_err(), "DATA on control stream must fail");

    let mut h3_req = H3Connection::new_established(H3Config::new());
    r.check(s, "h3_req_settings_rejected", h3_req.feed_request_frame(0, &settings_wire, false).is_err(), "SETTINGS on request stream must fail");

    // QPACK static + dynamic + Huffman round-trip (RFC 9204)
    let req_pairs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", b"/v1/qpack"), (b"x-custom", b"value-123")];
    let (mut enc_stream, mut field_blk) = (Vec::new(), Vec::new());
    let mut qenc = QpackEncoder::new(4096, true);
    qenc.encode_field_section(req_pairs, &mut field_blk, Some(&mut enc_stream));
    let (mut qdec, mut qsc) = (QpackDecoder::new(4096, 0), QpackScratch::new());
    let ok_qpack_dyn = qdec.feed_encoder_stream(&enc_stream).is_ok() && qdec.decode_field_section(&field_blk, &mut qsc, 65_536).is_ok() && validate_h3_request(&qsc, &sec_cfg).is_ok();
    r.check(s, "qpack_dyn_huffman_rt", ok_qpack_dyn, "QPACK dynamic+Huffman round-trip failed");

    // QPACK error vectors: RIC > insert_count with max_blocked_streams=0, capacity > max, bad static index, bad encoder stream
    let mut qdec_strict = QpackDecoder::new(4096, 0);
    r.check(s, "qpack_ric_exceeds_insert_count", qdec_strict.decode_field_section(&[0x02, 0x00, 0x80], &mut qsc, 65_536).is_err(), "RIC > insert_count must fail when unblocked");
    r.check(s, "qpack_capacity_exceeds_max", QpackDecoder::new(64, 0).feed_encoder_stream(&[0x3f, 0xe1, 0x1f]).is_err(), "QPACK capacity > max must fail");
    r.check(s, "qpack_static_index_oob", QpackDecoder::new(4096, 0).decode_field_section(&[0x00, 0x00, 0xff, 0x40], &mut qsc, 65_536).is_err(), "OOB QPACK static index must fail");
    r.check(s, "qpack_dup_empty_table", QpackDecoder::new(4096, 0).feed_encoder_stream(&[0x00]).is_err(), "QPACK duplicate on empty table must fail");

    // H3 header validation: forbidden connection / transfer-encoding / uppercase / pseudo-in-trailer
    let bad_h3_reqs: &[(&str, HeaderList<'_>)] = &[
        ("h3_forbidden_connection", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"connection", b"close")]),
        ("h3_forbidden_te_chunked", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"transfer-encoding", b"chunked")]),
        ("h3_uppercase_hdr", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"X-Upper", b"1")]),
        ("h3_crlf_injection", &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-a", b"ok\r\nX-Smug: 1")]),
    ];
    for &(name, hdrs) in bad_h3_reqs {
        let mut blk = Vec::new();
        QpackEncoder::new(0, false).encode_field_section(hdrs, &mut blk, None);
        let mut d = QpackDecoder::new(0, 0);
        r.check(s, name, d.decode_field_section(&blk, &mut qsc, 65_536).is_ok() && validate_h3_request(&qsc, &sec_cfg).is_err(), "invalid H3 request must fail");
    }
    let mut ok_h3_resp = Vec::new();
    QpackEncoder::new(0, false).encode_field_section(&[(b":status", b"200")], &mut ok_h3_resp, None);
    let mut d0 = QpackDecoder::new(0, 0);
    r.check(s, "h3_valid_resp", d0.decode_field_section(&ok_h3_resp, &mut qsc, 65_536).is_ok() && validate_h3_response(&qsc, &sec_cfg).is_ok(), "valid H3 response rejected");
    r.check(s, "h3_resp_not_trailer", validate_h3_trailers(&qsc, &sec_cfg).is_err(), "H3 response block must not validate as trailers");
}

fn run_rfc3986_uri_authority(r: &mut ConformanceReport) {
    let s = "rfc3986_uri";

    // Target forms
    r.check(s, "form_origin", parse_target_bytes(b"/v1/items?a=1&b=2").is_ok_and(|t| t.form() == TargetForm::Origin), "origin form failed");
    r.check(s, "form_absolute", parse_target_bytes(b"https://api.example.com:8443/v1?x=1").is_ok_and(|t| t.form() == TargetForm::Absolute), "absolute form failed");
    r.check(s, "form_authority", parse_target_bytes(b"example.com:443").is_ok_and(|t| t.form() == TargetForm::Authority), "authority form failed");
    r.check(s, "form_asterisk", parse_target_bytes(b"*").is_ok_and(|t| t.form() == TargetForm::Asterisk), "asterisk form failed");

    // IPv6 & Authority edge cases
    r.check(s, "ipv6_loopback_port", parse_authority_bytes(b"[::1]:8080").is_ok_and(|a| a.port == Some(8080) && a.host_unbracketed(b"[::1]:8080") == b"::1"), "IPv6 authority failed");
    r.check(s, "ipv6_full_port", parse_authority_bytes(b"[2001:db8::1]:443").is_ok_and(|a| a.port == Some(443)), "IPv6 2001:db8::1 failed");
    r.check(s, "ipv6_unclosed_bracket", parse_authority_bytes(b"[::1").is_err(), "unclosed IPv6 bracket must fail");
    r.check(s, "port_overflow_65536", parse_authority_bytes(b"example.com:65536").is_err(), "port 65536 must fail");
    r.check(s, "port_non_digit", parse_authority_bytes(b"example.com:80a").is_err(), "non-digit port must fail");
    r.check(s, "authority_space_rejected", parse_authority_bytes(b"bad host:80").is_err(), "space in authority must fail");

    // Differential URL parser adversarial edge cases (backslash, userinfo, CTL, percent-encoding, dot-segments)
    let strict_rejects: &[(&str, &[u8])] = &[
        ("uri_backslash_confusion", b"http://evil.com\\@good.com/"),
        ("uri_space_in_path", b"/a b"),
        ("uri_nul_in_path", b"/a\x00b"),
        ("uri_cr_in_path", b"/a\rb"),
        ("uri_lf_in_path", b"/a\nb"),
        ("uri_empty", b""),
        ("uri_bad_port_overflow", b"http://example.com:99999/x"),
        ("uri_userinfo_double_at", b"http://a@b@c.com/"),
    ];
    for &(name, raw) in strict_rejects {
        r.check(s, name, parse_target_bytes(raw).is_err(), "adversarial URI must be rejected in strict mode");
    }

    // Strict-to-browser monotonicity on valid URIs (percent-encoding, dot-segments, IPv6)
    let valid_uris: &[&[u8]] = &[b"/a/b/../c?k=%2F&v=%20", b"/./a", b"http://[::1]:8080/path?q=1", b"https://example.com/a%20b"];
    for &u in valid_uris {
        let sp = Span { off: 0, len: u.len() as u32 };
        let st = parse_target_bytes(u);
        let br = parse_target_with_browser(u, sp, true);
        r.check(s, "uri_valid_monotonic", st.is_ok() && st == br, "strict/browser URI monotonicity violated");
    }
}

fn run_rfc9651_structured_fields(r: &mut ConformanceReport) {
    let s = "rfc9651_structured_fields";

    // RFC 9218 / RFC 9651 Priority dictionary vectors (H2 StreamPriority <-> H3 H3Priority parity)
    let cases: &[PrioCase<'_>] = &[
        ("prio_empty_default", b"", Some((3, false))),
        ("prio_u0_inc", b"u=0, i", Some((0, true))),
        ("prio_u7_bool_true", b"u=7, i=?1", Some((7, true))),
        ("prio_u2_bool_false", b"u=2, i=?0", Some((2, false))),
        ("prio_unknown_params_ignored", b"u=1;foo=bar, x=99, i", Some((1, true))),
        ("prio_out_of_range_u8_ignored", b"u=8, i", Some((3, true))),
        ("prio_negative_u_ignored", b"u=-1", Some((3, false))),
        ("prio_dup_key_last_wins", b"u=1, u=5", Some((5, false))),
        ("prio_ctl_crlf_rejected", b"u=1\r\n", None),
        ("prio_ctl_nul_rejected", b"u=1\x00", None),
    ];
    for &(name, raw, exp) in cases {
        let h2p = StreamPriority::try_parse(raw);
        let h3p = H3Priority::parse(raw);
        let matches_exp = match exp {
            Some((u, i)) => h2p == Some(StreamPriority { urgency: u, incremental: i }) && h3p == Some(H3Priority { urgency: u, incremental: i }),
            None => h2p.is_none() && h3p.is_none(),
        };
        r.check(s, name, matches_exp, "RFC 9651/9218 Priority parse mismatch");
        if let (Some(p2), Some(p3)) = (h2p, h3p) {
            let (mut b2, mut b3) = (Vec::new(), Vec::new());
            let ok_enc = p2.encode(&mut b2).is_ok() && p3.encode(&mut b3).is_ok() && b2 == b3 && StreamPriority::try_parse(&b2) == Some(p2) && H3Priority::parse(&b3) == Some(p3);
            r.check(s, name, ok_enc, "RFC 9651/9218 Priority encode round-trip mismatch");
        }
    }

    // Cache-Control RFC 9111 list & quoted-string edge cases
    r.check(s, "cc_empty_list_elements", parse_cache_control(b", , max-age=10, ").is_ok_and(|c| c.max_age == Some(10)), "empty list elements failed");
    r.check(s, "cc_escaped_quote_param", parse_cache_control(b"no-cache=\"X-Foo, \\\"Bar\\\"\", max-age=5").is_ok_and(|c| c.no_cache() && c.max_age == Some(5)), "escaped quoted-string failed");
    r.check(s, "cc_unterminated_quote_rejected", parse_cache_control(b"private=\"unterminated").is_err(), "unterminated quote must fail");
}

fn run_all_conformance() -> ConformanceReport {
    let mut r = ConformanceReport::default();
    run_rfc9110_9111_9112_h1spec(&mut r);
    run_rfc9113_h2spec_hpack(&mut r);
    run_rfc9114_h3spec_qpack(&mut r);
    run_rfc3986_uri_authority(&mut r);
    run_rfc9651_structured_fields(&mut r);
    println!("rfc_conformance passed={} failed={}", r.passed, r.failed);
    r
}

fn parse_cli<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<bool, String> {
    let mut help = false;
    for a in args {
        match a.as_ref() {
            "-h" | "--help" => help = true,
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(help)
}

fn main() -> ExitCode {
    if parse_cli(std::env::args().skip(1)).unwrap_or_else(die_arg) {
        println!("Usage: rfc_conformance [OPTIONS]\n\nOptions:\n  -h, --help    Print this help message and exit.");
        return ExitCode::SUCCESS;
    }
    run_all_conformance().exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_conformance_all_vectors_pass() {
        let r = run_all_conformance();
        assert!(r.passed >= 80, "expected >= 80 conformance checks, got {}", r.passed);
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "conformance failures: {r:?}");
        assert_eq!((parse_cli(["--help"]).unwrap(), parse_cli(["-h"]).unwrap(), parse_cli::<[&str; 0], _>([]).unwrap()), (true, true, false));
        assert!(parse_cli(["--unknown"]).is_err());
    }
}
