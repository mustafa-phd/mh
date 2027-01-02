//! Integration tests for static LUTs, compact stack containers, single-pass RFC codecs,
//! resumable framing, unified HTTP/1.1 encoding, strict RequestHead, and OutboundHeaderValidator.

use crate::common::enc_with;
use marbhttp_header_secure::auth::{parse_authorization, parse_challenges, AuthPayload, AuthScheme, Credentials};
use marbhttp_header_secure::binary_http::{write_http1_request, BinaryHttpError, OutboundHeaderValidator, OutboundMode, RequestMethod};
use marbhttp_header_secure::sfv::Item;
use marbhttp_header_secure::uri::{normalize_path, UriNormalizeError};
use marbhttp_header_secure::{
    _swar, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, validate_response_headers, Header, HeaderIndex, KnownHeader, SecureConfig, SecureError, SliceSink,
    Span, TE_TOKEN_CHARS, TOKEN_MAP,
};
fn find_sp(raw: &[u8], needle: &[u8]) -> Span {
    let off = raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32;
    Span { off, len: needle.len() as u32 }
}
fn hdr_pair(raw: &[u8], n: &[u8], v: &[u8]) -> Header {
    Header { name: find_sp(raw, n), value: find_sp(raw, v) }
}
#[test]
fn static_luts_and_swar_scanners() {
    assert_eq!((core::mem::size_of::<HeaderIndex>(), TOKEN_MAP, *_swar::HEX_LOWER, *_swar::HEX_UPPER), (80, TE_TOKEN_CHARS, *b"0123456789abcdef", *b"0123456789ABCDEF"));
    let sample = b"0123456789abcdef:value\r\nnext";
    assert_eq!((_swar::find_byte_swar(sample, b':'), _swar::find_colon_swar(sample, 0), _swar::find_byte_from_swar(sample, 17, b'v'), _swar::find_byte_from_swar(sample, 17, b'z')), (Some(16), Some(16), Some(17), None));
    for (inp, exp) in [(sample.as_slice(), Some(22)), (b"abcdefg\nrest".as_slice(), Some(7)), (b"no-eol-here-at-all".as_slice(), None)] {
        assert_eq!(_swar::find_eol_swar(inp, 0), exp);
    }
}
#[test]
fn header_index_80b_multi_slot_tracking() {
    let raw = b"Host: a.com\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n";
    let hs = [hdr_pair(raw, b"Host", b"a.com"), hdr_pair(raw, b"Set-Cookie", b"a=1"), hdr_pair(raw, b"Set-Cookie", b"b=2"), hdr_pair(raw, b"X-Forwarded-For", b"1.1.1.1"), hdr_pair(raw, b"X-Forwarded-For", b"2.2.2.2")];
    let idx = HeaderIndex::from_headers(raw, &hs);
    for (kh, val, multi) in [(KnownHeader::Host, Some(b"a.com".as_slice()), false), (KnownHeader::SetCookie, Some(b"a=1"), true), (KnownHeader::XForwardedFor, Some(b"1.1.1.1"), true)] {
        assert_eq!((idx.get(kh, raw, &hs), idx.has_multiple(kh)), (val, multi));
    }
    assert_eq!(idx.get(KnownHeader::UserAgent, raw, &hs), None);
}
#[test]
fn sfv_params_dedup_many_unique_keys_nostd_compatible() {
    // 40 unique keys + duplicates of early/late keys; exercises both std/alloc and no_std O(N) dedup paths.
    let raw = b"1;k00=0;k01=1;k02=2;k03=3;k04=4;k05=5;k06=6;k07=7;k08=8;k09=9;\
    k10=10;k11=11;k12=12;k13=13;k14=14;k15=15;k16=16;k17=17;k18=18;k19=19;\
    k20=20;k21=21;k22=22;k23=23;k24=24;k25=25;k26=26;k27=27;k28=28;k29=29;\
    k30=30;k31=31;k32=32;k33=33;k34=34;k35=35;k36=36;k37=37;k38=38;k39=39;\
    k00=100;k19=119;k39=139";
    let item = Item::parse(raw).unwrap();
    let out = enc_with(1024, |s| item.encode(s));
    // Last-wins deduplication: k00=100, k19=119, k39=139, and each key appears once.
    assert!(
        out.windows(8).any(|w| w == b";k00=100")
            && !out.windows(6).any(|w| w == b";k00=0")
            && out.windows(8).any(|w| w == b";k19=119")
            && out.windows(8).any(|w| w == b";k39=139")
            && out.iter().filter(|&&b| b == b';').count() == 40
    );
    // Direct Params::encode with >=4 params and no duplicates.
    assert_eq!(enc_with(64, |s| Item::parse(b"1;a=1;b=2;c=3;d=4;e=5").unwrap().params.encode(s)), b";a=1;b=2;c=3;d=4;e=5");
}
#[test]
fn auth_cached_and_fallback_param_iter() {
    fn find_val<'a>(mut it: marbhttp_header_secure::auth::AuthParamIter<'a>, key: &[u8]) -> Option<&'a [u8]> {
        it.find_map(|r| {
            let p = r.unwrap();
            (p.name == key).then_some(p.value)
        })
    }
    let Credentials::Digest(it) = parse_authorization(b"Digest username=\"alice\", realm=\"r\", nonce=\"n\", uri=\"/\", response=\"00\", qop=auth, nc=00000001, cnonce=\"c\"").unwrap() else {
        panic!("expected Digest");
    };
    let Credentials::Digest(it10) = parse_authorization(b"Digest p1=v1, p2=\"v2\", p3=v3, p4=v4, p5=v5, p6=v6, p7=v7, p8=v8, p9=\"v9\", p10=v10").unwrap() else {
        panic!("expected Digest");
    };
    let ch = parse_challenges(b"Bearer a=1, b=2, c=3, d=4, e=5, f=6, g=7, h=8, i=9, j=\"10\"").next().unwrap().unwrap();
    let AuthPayload::Params(params) = ch.payload else { panic!("expected Params challenge") };
    assert_eq!(
        (
            it.count(),
            find_val(it, b"username"),
            find_val(it, b"cnonce"),
            find_val(it, b"qop"),
            it10.count(),
            find_val(it10, b"p1"),
            find_val(it10, b"p9"),
            find_val(it10, b"p10"),
            ch.scheme,
            params.count(),
            find_val(params, b"j")
        ),
        (8, Some(b"alice".as_slice()), Some(b"c".as_slice()), Some(b"auth".as_slice()), 10, Some(b"v1".as_slice()), Some(b"v9".as_slice()), Some(b"v10".as_slice()), AuthScheme::Bearer, 10, Some(b"10".as_slice()))
    );
}
#[test]
fn uri_normalize_path_resumes_past_64_segments_without_reparse() {
    let mut out = [0u8; 800];
    let mut norm = |inp: &[u8]| {
        let mut sink = SliceSink::new(&mut out);
        normalize_path(inp, &mut sink).map(|_| sink.as_slice().to_vec())
    };
    // Prefix-overflow: 70 clean segments followed by a dot segment.
    let res = norm(&[b"/s1".repeat(70), b"/../ok".to_vec()].concat()).unwrap();
    assert!(res.ends_with(b"/s1/ok") && res.len() == 69 * 3 + 3);
    // Loop-overflow: dot segment early, then 70 more segments, then `..`.
    let res2 = norm(&[b"/a/../b".as_slice(), &b"/s2".repeat(70), b"/../end"].concat()).unwrap();
    assert!(res2.starts_with(b"/b/s2") && res2.ends_with(b"/s2/end") && res2.len() == 2 + 69 * 3 + 4);
    // >256 depth still fails with PathTooDeep.
    assert_eq!(norm(&b"/a".repeat(260)), Err(UriNormalizeError::PathTooDeep));
}
#[test]
fn resumable_framing_handoff_parity() {
    // Request where fast scan validates early headers (Host, User-Agent, Accept) and then hits
    // slow-path headers (Transfer-Encoding: chunked, Expect: 100-continue, Upgrade: h2c).
    let raw = b"POST /upload HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: test\r\nAccept: */*\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    let hs =
        [hdr_pair(raw, b"Host", b"api.example.com"), hdr_pair(raw, b"User-Agent", b"test"), hdr_pair(raw, b"Accept", b"*/*"), hdr_pair(raw, b"Expect", b"100-continue"), hdr_pair(raw, b"Transfer-Encoding", b"chunked")];
    let cfg = SecureConfig::new();
    let m1 = validate_request_headers_strict(raw, &hs, &cfg, Some(find_sp(raw, b"/upload")), 1, Some(find_sp(raw, b"POST"))).unwrap();
    let m2 = validate_preparsed_request_headers(raw, &hs, &cfg, Some(find_sp(raw, b"/upload")), 1, Some(find_sp(raw, b"POST"))).unwrap();
    assert_eq!((m1, m1.is_chunked, m1.expect_100_continue, m1.host), (m2, true, true, Some(find_sp(raw, b"api.example.com"))));
    // Response with early normal headers then 204 + Content-Length (hits fast-scan completion -> resume for error)
    let rraw = b"HTTP/1.1 204 No Content\r\nServer: mh\r\nContent-Length: 5\r\n\r\n";
    let rhs = [hdr_pair(rraw, b"Server", b"mh"), hdr_pair(rraw, b"Content-Length", b"5")];
    assert_eq!((validate_response_headers(rraw, &rhs, &cfg, 1, Some(204)), validate_preparsed_response_headers(rraw, &rhs, &cfg, 1, Some(204))), (Err(SecureError::UnexpectedBody), Err(SecureError::UnexpectedBody)));
}
#[test]
fn write_http1_block_large_multi_cookie_no_truncation() {
    let (mut raw, mut pos, v_chunk, mut out) = ([0u8; 2048], 0usize, [b'x'; 400], [0u8; 2048]);
    let mut add = |s: &[u8]| {
        let off = pos as u32;
        raw[pos..pos + s.len()].copy_from_slice(s);
        pos += s.len();
        Span { off, len: s.len() as u32 }
    };
    let (m, p, a, c_name) = (add(b"GET"), add(b"/cookies"), add(b"example.com"), add(b"cookie"));
    let reg = [add(&v_chunk), add(&v_chunk), add(&v_chunk)].map(|value| Header { name: c_name, value });
    let mut sink = SliceSink::new(&mut out);
    write_http1_request(m, Some(a), Some(p), None, &reg, &raw[..pos], &mut sink).unwrap();
    let (wire, expected_prefix) = (sink.as_slice(), b"GET /cookies HTTP/1.1\r\nhost: example.com\r\ncookie: ");
    assert!(wire.starts_with(expected_prefix) && wire.ends_with(b"\r\n\r\n"));
    let cookie_val = &wire[expected_prefix.len()..wire.len() - 4];
    // 3 * 400 + 2 * 2 ("; ") = 1204 bytes of cookie value, no truncation!
    assert_eq!((cookie_val.len(), &cookie_val[400..402], &cookie_val[802..804]), (1204, b"; ".as_slice(), b"; ".as_slice()));
}
#[test]
fn outbound_header_validator_streaming_matrix() {
    let cfg = SecureConfig::new().with_allow_extended_connect(true);
    // 1. Standard request with pseudo-headers in non-canonical order, priority, capsule-protocol, and provenance flags.
    let mut req = OutboundHeaderValidator::new(OutboundMode::Request);
    for (k, v) in [(b":path".as_slice(), b"/stream".as_slice()), (b":method", b"POST"), (b":scheme", b"https"), (b":authority", b"example.com")] {
        req.push(k, v, &cfg).unwrap();
    }
    for (k, v, nf) in [(b"host".as_slice(), b"EXAMPLE.COM".as_slice(), false), (b"content-length", b"42", false), (b"priority", b"u=1, i", true), (b"capsule-protocol", b"?1", true), (b"x-custom", b"ok", true)] {
        req.push_regular(k, v, nf, false, &cfg).unwrap();
    }
    let summary = req.finish(&cfg).unwrap();
    assert_eq!(
        (summary.method, summary.status, summary.content_length, summary.header_count, summary.is_extended_connect, summary.has_priority, summary.has_capsule_protocol),
        (Some(RequestMethod::Other), None, Some(42), 9, false, true, true)
    );
    assert!(summary.total_list_size > 9 * 32);
    // 2. Extended CONNECT
    let mut ext = OutboundHeaderValidator::new(OutboundMode::Request);
    for (k, v) in [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example.com"), (b":path", b"/chat")] {
        ext.push(k, v, &cfg).unwrap();
    }
    let ext_sum = ext.finish(&cfg).unwrap();
    assert_eq!((ext_sum.method, ext_sum.is_extended_connect), (Some(RequestMethod::Connect), true));
    // 3. Reject pseudo after regular
    let mut bad_order = OutboundHeaderValidator::new(OutboundMode::Request);
    bad_order.push(b":method", b"GET", &cfg).unwrap();
    bad_order.push_regular(b"x-a", b"1", false, false, &cfg).unwrap();
    assert_eq!(bad_order.push(b":scheme", b"https", &cfg), Err(BinaryHttpError::InvalidPseudoHeader));
    // 4. Response with 204 + content-length rejected
    let mut resp204 = OutboundHeaderValidator::new(OutboundMode::Response);
    resp204.push(b":status", b"204", &cfg).unwrap();
    assert_eq!(resp204.push_regular(b"content-length", b"0", false, false, &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)));
    // 5. Trailers with provenance flag and forbidden trailer rejection
    let mut trl = OutboundHeaderValidator::new(OutboundMode::Trailers);
    trl.push_regular(b"grpc-status", b"0", false, true, &cfg).unwrap();
    assert_eq!(trl.push_regular(b"host", b"a.com", false, false, &cfg), Err(BinaryHttpError::ForbiddenHeader));
    assert_eq!(trl.push(b":status", b"200", &cfg), Err(BinaryHttpError::InvalidPseudoHeader));
    assert_eq!(trl.finish(&cfg).unwrap().header_count, 3);
}
#[cfg(feature = "alloc")]
mod alloc_tests {
    extern crate alloc;
    use crate::common::mk_pairs;
    use alloc::{format, vec::Vec};
    use marbhttp_header_secure::binary_http::FieldBlock;
    use marbhttp_header_secure::{encode_http1_request_head_map, encode_http1_response_head_map, Entry, Header, HeaderMap, KnownHeader, RequestHead, SecureConfig, SecureError};
    #[test]
    fn compact_container_stack_sizes() {
        assert!(core::mem::size_of::<HeaderMap>() <= 200);
        assert!(core::mem::size_of::<FieldBlock>() <= 200);
    }
    #[test]
    fn header_map_clear_reuse_extend_over_64_and_entry_compaction() {
        let mut m = HeaderMap::new();
        m.insert(KnownHeader::Host, b"a.example").unwrap();
        m.insert("X-One", b"1").unwrap();
        m.clear();
        assert!(m.is_empty() && !m.contains_key(KnownHeader::Host) && !m.contains_key("x-one"));
        m.insert(KnownHeader::Host, b"b.example").unwrap();
        assert_eq!(m.get(KnownHeader::Host), Some(b"b.example".as_slice()));
        // extend_from_headers with >64 headers
        let owned: Vec<(alloc::string::String, alloc::string::String)> = (0..80).map(|i| (format!("X-Hdr-{i}"), format!("val-{i}"))).collect();
        let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        let (raw, hs) = mk_pairs(&pairs);
        m.extend_from_headers(&raw, &hs).unwrap();
        assert_eq!((m.len(), m.get("x-hdr-79")), (81, Some(b"val-79".as_slice())));
        // OccupiedEntry::insert churn triggering arena compaction on custom key
        let mut churn = HeaderMap::new();
        churn.insert("X-Churn", b"init").unwrap();
        for i in 0..120 {
            let Entry::Occupied(mut occ) = churn.entry("X-Churn") else { panic!("expected occupied entry") };
            occ.insert(format!("value-{i:04}-payload-for-compaction").as_bytes()).unwrap();
        }
        assert_eq!(churn.get("x-churn"), Some(b"value-0119-payload-for-compaction".as_slice()));
    }
    #[test]
    fn request_and_response_head_builder_append_with_and_into_headers() {
        use marbhttp_header_secure::ResponseHead;
        let (mut custom_map, mut resp_map) = (HeaderMap::new(), HeaderMap::new());
        custom_map.insert(KnownHeader::Host, b"replaced.example").unwrap();
        resp_map.insert(KnownHeader::Server, b"mh").unwrap();
        let req_headers = RequestHead::new(b"GET", b"/items")
            .unwrap()
            .header(KnownHeader::Host, b"initial.example")
            .unwrap()
            .with_headers(custom_map)
            .append_header(b"x-tag", b"one")
            .unwrap()
            .append_header(b"x-tag", b"two")
            .unwrap()
            .into_headers();
        let resp_headers = ResponseHead::new(200).unwrap().with_headers(resp_map).append_header(KnownHeader::SetCookie, b"a=1").unwrap().append_header(KnownHeader::SetCookie, b"b=2").unwrap().into_headers();
        assert_eq!(
            (req_headers.get(KnownHeader::Host), req_headers.get_all(b"x-tag").collect::<Vec<_>>(), resp_headers.get(KnownHeader::Server), resp_headers.get_all(KnownHeader::SetCookie).collect::<Vec<_>>()),
            (Some(b"replaced.example".as_slice()), alloc::vec![b"one".as_slice(), b"two".as_slice()], Some(b"mh".as_slice()), alloc::vec![b"a=1".as_slice(), b"b=2".as_slice()])
        );
    }
    #[test]
    fn binary_http_macro_heads_methods_and_http1_translation() {
        use marbhttp_header_secure::binary_http::{RequestMethod, ValidationProvenance};
        struct MockScratch {
            buf: Vec<u8>,
            hdrs: Vec<Header>,
        }
        impl MockScratch {
            fn from_pairs(pairs: &[(&[u8], &[u8])]) -> Self {
                let (buf, hdrs) = mk_pairs(pairs);
                Self { buf, hdrs }
            }
            fn buffer(&self) -> &[u8] {
                &self.buf
            }
            fn headers(&self) -> &[Header] {
                &self.hdrs
            }
        }
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum MockErr {
            InvalidPseudoHeader,
            ForbiddenHeader,
            InvalidHeaderName,
            InvalidHeaderValue,
            BufferTooSmall,
            HeaderSecurity(SecureError),
            BodyTooLarge,
            ContentLengthMismatch,
        }
        marbhttp_header_secure::define_binary_http_validate!(
            "MockBin",
            MockReqHead,
            MockRespHead,
            MockScratch,
            MockErr,
            false,
            true,
            validate_mock_req,
            validate_mock_resp,
            validate_mock_trailers,
            |_sc: &MockScratch| ValidationProvenance::default()
        );
        let cfg = SecureConfig::new().with_allow_extended_connect(true);
        // Request with :authority and host: effective_host prefers :authority, regular_headers skips pseudos.
        let sc = MockScratch::from_pairs(&[(b":method", b"HEAD"), (b":scheme", b"https"), (b":authority", b"auth.example"), (b":path", b"/v1"), (b"host", b"AUTH.EXAMPLE"), (b"x-id", b"7")]);
        let req = validate_mock_req(&sc, &cfg).unwrap();
        assert_eq!((req.effective_host(&sc), req.regular_headers(&sc).len(), req.request_method(&sc)), (Some(b"auth.example".as_slice()), 2, RequestMethod::Head));
        let wire = super::enc_with(256, |s| req.write_http1(&sc, s));
        assert_eq!(wire, b"HEAD /v1 HTTP/1.1\r\nhost: AUTH.EXAMPLE\r\nx-id: 7\r\n\r\n");
        let mut verified = Vec::new();
        let outcome = req.to_verified_http1(&sc, &cfg, &mut verified).unwrap();
        assert_eq!((verified.as_slice(), outcome.header_count), (wire.as_slice(), 2));
        // Request with only host (no :authority): effective_host falls back to host.
        let sc_host = MockScratch::from_pairs(&[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b"host", b"fallback.example")]);
        let req_host = validate_mock_req(&sc_host, &cfg).unwrap();
        assert_eq!((req_host.effective_host(&sc_host), req_host.request_method(&sc_host)), (Some(b"fallback.example".as_slice()), RequestMethod::Other));
        // Extended CONNECT rejects write_http1 and to_verified_http1 with InvalidPseudoHeader.
        let sc_ext = MockScratch::from_pairs(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/ws")]);
        let req_ext = validate_mock_req(&sc_ext, &cfg).unwrap();
        assert_eq!(
            (req_ext.request_method(&sc_ext), req_ext.write_http1(&sc_ext, &mut Vec::new()), req_ext.to_verified_http1(&sc_ext, &cfg, &mut Vec::new())),
            (RequestMethod::Connect, Err(MockErr::InvalidPseudoHeader), Err(MockErr::InvalidPseudoHeader))
        );
        // Response regular_headers and write_http1.
        let sc_resp = MockScratch::from_pairs(&[(b":status", b"200"), (b"content-length", b"5"), (b"x-r", b"ok")]);
        let resp = validate_mock_resp(&sc_resp, &cfg).unwrap();
        assert_eq!((resp.regular_headers(&sc_resp).len(), super::enc_with(128, |s| resp.write_http1(&sc_resp, s)).as_slice()), (2, b"HTTP/1.1 200 \r\ncontent-length: 5\r\nx-r: ok\r\n\r\n".as_slice()));
        // Trailers helper sanity.
        let sc_trl = MockScratch::from_pairs(&[(b"x-checksum", b"abc")]);
        assert!(validate_mock_trailers(&sc_trl, &cfg).is_ok());
    }
    #[test]
    fn field_block_lazy_inline_clear_and_clone() {
        let mut fb = FieldBlock::new();
        assert!(fb.is_empty() && fb.clone().is_empty());
        fb.push(b"host", b"example.com");
        fb.push(b"x-a", b"1");
        let cloned = fb.clone();
        assert_eq!((cloned.len(), cloned.get(0)), (2, Some((b"host".as_slice(), b"example.com".as_slice()))));
        fb.clear();
        assert!(fb.is_empty());
        fb.push(b"x-reused", b"yes");
        fb.push(b"x-big", &[b'a'; 1500]);
        let spilled_clone = fb.clone();
        assert_eq!((fb.get(0), spilled_clone.len(), spilled_clone.get(1).unwrap().1.len()), (Some((b"x-reused".as_slice(), b"yes".as_slice())), 2, 1500));
    }
    #[test]
    fn request_head_strict_target_validation_and_unified_map_encode() {
        for (m, t) in [(b"GET".as_slice(), b"//evil.com".as_slice()), (b"GET", b"*"), (b"CONNECT", b"/path"), (b"GET", b"relative-no-slash")] {
            assert_eq!(RequestHead::new(m, t).unwrap_err(), SecureError::MalformedRequestTarget);
        }
        for (m, t) in [(b"OPTIONS".as_slice(), b"*".as_slice()), (b"CONNECT", b"tunnel.example:443"), (b"GET", b"http://example.com/a?b=1")] {
            assert!(RequestHead::new(m, t).is_ok());
        }
        // Map encode fallback path (underscore header with strict_no_underscores=false)
        let (mut m, mut resp_map, cfg, mut out) = (HeaderMap::new(), HeaderMap::new(), SecureConfig::new().with_strict_no_underscores(false), Vec::new());
        m.insert(KnownHeader::Host, b"example.com").unwrap();
        m.insert("X_Under", b"1").unwrap();
        let n = encode_http1_request_head_map(b"GET", b"/ok", &m, &cfg, &mut out).unwrap();
        assert_eq!(&out[..n], b"GET /ok HTTP/1.1\r\nhost: example.com\r\nX_Under: 1\r\n\r\n");
        resp_map.insert("X_Under", b"1").unwrap();
        out.clear();
        let rn = encode_http1_response_head_map(200, &resp_map, &cfg, &mut out).unwrap();
        assert_eq!(&out[..rn], b"HTTP/1.1 200 OK\r\nX_Under: 1\r\n\r\n");
    }
    #[test]
    fn sanitize_hop_by_hop_strips_proxy_auth_and_protects_forwarding_and_framing() {
        use marbhttp_header_secure::ResponseHead;
        let mut req = RequestHead::new(b"GET", b"/api").unwrap();
        let protected: &[(KnownHeader, &[u8])] = &[
            (KnownHeader::Host, b"origin.example"),
            (KnownHeader::ContentLength, b"12"),
            (KnownHeader::Authorization, b"Bearer secret"),
            (KnownHeader::Forwarded, b"for=192.0.2.1;proto=https"),
            (KnownHeader::XForwardedFor, b"192.0.2.1"),
            (KnownHeader::XForwardedHost, b"edge.example"),
            (KnownHeader::XForwardedProto, b"https"),
        ];
        for &(k, v) in protected {
            req.headers_mut().insert(k, v).unwrap();
        }
        for &(k, v) in &[
            (KnownHeader::ProxyAuthorization, b"Basic dXNlcjpwYXNz".as_slice()),
            (KnownHeader::ProxyAuthenticate, b"Basic realm=\"proxy\""),
            (KnownHeader::Connection, b"keep-alive, X-Hop-Custom, Host, Content-Length, Authorization, Forwarded, X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto"),
        ] {
            req.headers_mut().insert(k, v).unwrap();
        }
        for (k, v) in [("Keep-Alive", b"timeout=5".as_slice()), ("Proxy-Connection", b"keep-alive"), ("X-Hop-Custom", b"drop-me"), ("X-Keep-Custom", b"stay")] {
            req.headers_mut().insert(k, v).unwrap();
        }
        req.sanitize_hop_by_hop(false);
        // Hop-by-hop + Proxy-Auth* + custom nominated header must be stripped.
        assert!(
            [KnownHeader::Connection, KnownHeader::ProxyAuthorization, KnownHeader::ProxyAuthenticate].iter().all(|&k| !req.headers().contains_key(k))
                && ["Keep-Alive", "Proxy-Connection", "X-Hop-Custom"].iter().all(|&k| !req.headers().contains_key(k))
                && protected.iter().all(|&(k, v)| req.headers().get(k) == Some(v))
                && req.headers().get("X-Keep-Custom") == Some(b"stay".as_slice())
        );
        // ResponseHead also unconditionally strips Proxy-Authenticate / Proxy-Authorization.
        let mut resp = ResponseHead::new(200).unwrap();
        for &(k, v) in &[
            (KnownHeader::ProxyAuthenticate, b"Basic realm=\"corp\"".as_slice()),
            (KnownHeader::ProxyAuthorization, b"Basic abc"),
            (KnownHeader::ContentLength, b"4"),
            (KnownHeader::Connection, b"Content-Length, X-Resp-Hop"),
        ] {
            resp.headers_mut().insert(k, v).unwrap();
        }
        resp.headers_mut().insert("X-Resp-Hop", b"bye").unwrap();
        resp.sanitize_hop_by_hop(false);
        assert!(
            [KnownHeader::ProxyAuthenticate, KnownHeader::ProxyAuthorization, KnownHeader::Connection].iter().all(|&k| !resp.headers().contains_key(k))
                && !resp.headers().contains_key("X-Resp-Hop")
                && resp.headers().get(KnownHeader::ContentLength) == Some(b"4".as_slice())
        );
    }
}
#[test]
fn hop_by_hop_and_protected_target_predicates_nostd() {
    use marbhttp_header_secure::{is_hop_by_hop_header, is_hop_by_hop_known, is_protected_connection_target, is_protected_forwarding_header};
    for kh in [KnownHeader::Connection, KnownHeader::ProxyAuthenticate, KnownHeader::ProxyAuthorization, KnownHeader::Te, KnownHeader::Trailer, KnownHeader::TransferEncoding, KnownHeader::Upgrade] {
        assert!(is_hop_by_hop_known(kh) && is_hop_by_hop_header(kh.as_bytes()));
    }
    for name in [b"Keep-Alive".as_slice(), b"Proxy-Connection", b"Proxy-Authenticate", b"PROXY-AUTHORIZATION"] {
        assert!(is_hop_by_hop_header(name));
    }
    assert!(!is_hop_by_hop_known(KnownHeader::Host) && !is_hop_by_hop_header(b"Authorization"));
    for (name, fwd, conn) in [
        (b"Forwarded".as_slice(), true, true),
        (b"x-forwarded-for", true, true),
        (b"X-FORWARDED-HOST", true, true),
        (b"X-Forwarded-Proto", true, true),
        (b"Host", false, true),
        (b"Content-Length", false, true),
        (b"Authorization", false, true),
        (b"X-Custom-Hop", false, false),
        (b"Keep-Alive", false, false),
    ] {
        assert_eq!((is_protected_forwarding_header(name), is_protected_connection_target(name)), (fwd, conn));
    }
}
#[test]
fn swar_canonical_helper_exports() {
    for (m, ok) in [(b"GET".as_slice(), true), (b"CONNECT", true), (b"OPTIONS", true), (b"get", false), (b"PURGE", false)] {
        assert_eq!(_swar::is_standard_method(m), ok);
    }
    for (te, exp) in [(b"gzip, chunked".as_slice(), Some(true)), (b"chunked", Some(true)), (b"gzip", Some(false)), (b"chunked, gzip", None), (b"", None)] {
        assert_eq!(_swar::te_list_line(te), exp);
    }
    for (st, nb) in [(100, true), (199, true), (204, true), (304, true), (200, false), (404, false)] {
        assert_eq!(_swar::no_body_status(st), nb);
    }
}
#[test]
fn outbound_host_parity_request_and_response() {
    use marbhttp_header_secure::binary_http::{validate_outbound_request, validate_outbound_response};
    let strict_cfg = SecureConfig::new().with_require_authority_or_host(true);
    let lax_cfg = SecureConfig::new().with_require_authority_or_host(false);
    // Hostless http/https requests rejected when require_authority_or_host is enabled.
    for scheme in [b"http".as_slice(), b"https", b"HTTP", b"HTTPS"] {
        let mut v = OutboundHeaderValidator::new(OutboundMode::Request);
        v.push(b":method", b"GET", &strict_cfg).unwrap();
        v.push(b":scheme", scheme, &strict_cfg).unwrap();
        v.push(b":path", b"/resource", &strict_cfg).unwrap();
        assert_eq!(v.finish(&strict_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)));
        assert_eq!(validate_outbound_request(b"GET", Some(scheme), None, Some(b"/resource"), core::iter::empty(), &strict_cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)));
        // Same request succeeds when require_authority_or_host is disabled.
        assert!(v.finish(&lax_cfg).is_ok());
        assert!(validate_outbound_request(b"GET", Some(scheme), None, Some(b"/resource"), core::iter::empty(), &lax_cfg).is_ok());
    }
    // Providing either :authority or host satisfies require_authority_or_host.
    assert!(validate_outbound_request(b"GET", Some(b"https"), Some(b"example.com"), Some(b"/"), core::iter::empty(), &strict_cfg).is_ok());
    assert!(validate_outbound_request(b"GET", Some(b"https"), None, Some(b"/"), [(b"host".as_slice(), b"example.com".as_slice())], &strict_cfg).is_ok());
    // Non-http/https scheme is exempt from require_authority_or_host.
    assert!(validate_outbound_request(b"GET", Some(b"ftp"), None, Some(b"/file"), core::iter::empty(), &strict_cfg).is_ok());
    // Response mode accepts duplicate host headers (matching inbound validate_response).
    let mut resp = OutboundHeaderValidator::new(OutboundMode::Response);
    resp.push(b":status", b"200", &strict_cfg).unwrap();
    resp.push_regular(b"host", b"a.example", false, false, &strict_cfg).unwrap();
    resp.push_regular(b"host", b"b.example", false, false, &strict_cfg).unwrap();
    let rsum = resp.finish(&strict_cfg).unwrap();
    assert_eq!((rsum.status, rsum.header_count), (Some(200), 3));
    assert_eq!(validate_outbound_response(200, [(b"host".as_slice(), b"a.example".as_slice()), (b"host".as_slice(), b"b.example".as_slice())], &strict_cfg), Ok(None));
}
#[test]
fn outbound_push_with_provenance_and_request_method_from_bytes() {
    for (m, exp) in
        [(b"HEAD".as_slice(), RequestMethod::Head), (b"CONNECT", RequestMethod::Connect), (b"GET", RequestMethod::Other), (b"POST", RequestMethod::Other), (b"head", RequestMethod::Other), (b"", RequestMethod::Other)]
    {
        assert_eq!(RequestMethod::from_bytes(m), exp);
    }
    let cfg = SecureConfig::new();
    let mut req = OutboundHeaderValidator::new(OutboundMode::Request);
    for (k, v, nf) in
        [(b":method".as_slice(), b"HEAD".as_slice(), false), (b":scheme", b"https", false), (b":authority", b"api.example", false), (b":path", b"/ping", false), (b"x-fast", b"ok", true), (b"x-checked", b"val", false)]
    {
        req.push_with_provenance(k, v, nf, false, &cfg).unwrap();
    }
    assert_eq!(req.header_count(), 6);
    assert!(req.total_list_size() > 6 * 32);
    assert_eq!(req.finish(&cfg).unwrap().method, Some(RequestMethod::Head));
    let mut trl = OutboundHeaderValidator::new(OutboundMode::Trailers);
    trl.push_with_provenance(b"grpc-status", b"0", false, true, &cfg).unwrap();
    assert_eq!(trl.push_with_provenance(b"connection", b"close", false, false, &cfg), Err(BinaryHttpError::ForbiddenHeader));
    assert!(trl.finish(&cfg).is_ok());
}
#[test]
fn header_index_get_span_and_connection_signals_has_upgrade() {
    let raw = b"Host: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n";
    let hs = [hdr_pair(raw, b"Host", b"example.com"), hdr_pair(raw, b"Connection", b"keep-alive, Upgrade"), hdr_pair(raw, b"Upgrade", b"websocket")];
    let idx = HeaderIndex::from_headers(raw, &hs);
    assert_eq!(
        (idx.get_span(KnownHeader::Host, raw, &hs), idx.get_span(KnownHeader::Upgrade, raw, &hs), idx.get_span(KnownHeader::Cookie, raw, &hs)),
        (Some(find_sp(raw, b"example.com")), Some(find_sp(raw, b"websocket")), None)
    );
    // Overflow slot (>= 254) lookup via get_span.
    let mut many = [hdr_pair(raw, b"Host", b"example.com"); 256];
    many[255] = hdr_pair(raw, b"Upgrade", b"websocket");
    assert_eq!(HeaderIndex::from_headers(raw, &many).get_span(KnownHeader::Upgrade, raw, &many), Some(find_sp(raw, b"websocket")));
    // ConnectionSignals::has_upgrade on upgrade vs non-upgrade requests.
    let cfg = SecureConfig::new();
    let meta_up = validate_request_headers_strict(raw, &hs, &cfg, None, 1, None).unwrap();
    assert!(meta_up.connection.has_upgrade() && meta_up.connection.has_keep_alive() && !meta_up.connection.has_close());
    let raw_no_up = b"Host: example.com\r\nConnection: close\r\n\r\n";
    let hs_no_up = [hdr_pair(raw_no_up, b"Host", b"example.com"), hdr_pair(raw_no_up, b"Connection", b"close")];
    let meta_no_up = validate_request_headers_strict(raw_no_up, &hs_no_up, &cfg, None, 1, None).unwrap();
    assert!(!meta_no_up.connection.has_upgrade() && meta_no_up.connection.has_close());
}
#[test]
fn expect_417_and_valid_100_continue_across_fast_and_cold_paths() {
    use marbhttp_header_secure::FramingState;
    let cfg = SecureConfig::new();
    // Unsupported Expect tokens MUST be rejected with ExpectationFailed (417) on all paths.
    for val in [b"something-else".as_slice(), b"", b"   ", b", ,", b"100-continue, bogus", b"bogus, 100-continue", b"100-continue-extra"] {
        let mut raw = [0u8; 160];
        let p1 = b"POST /up HTTP/1.1\r\nHost: a.example\r\nExpect: ";
        let p2 = b"\r\nContent-Length: 5\r\n\r\n";
        let n = p1.len() + val.len() + p2.len();
        raw[..p1.len()].copy_from_slice(p1);
        raw[p1.len()..p1.len() + val.len()].copy_from_slice(val);
        raw[p1.len() + val.len()..n].copy_from_slice(p2);
        let slice = &raw[..n];
        let hs = [
            Header { name: Span { off: 19, len: 4 }, value: Span { off: 25, len: 9 } },
            Header { name: Span { off: 36, len: 6 }, value: Span { off: p1.len() as u32, len: val.len() as u32 } },
            Header { name: Span { off: (p1.len() + val.len() + 2) as u32, len: 14 }, value: Span { off: (p1.len() + val.len() + 18) as u32, len: 1 } },
        ];
        assert_eq!(validate_request_headers_strict(slice, &hs, &cfg, Some(Span { off: 5, len: 3 }), 1, Some(Span { off: 0, len: 4 })), Err(SecureError::ExpectationFailed));
        assert_eq!(validate_preparsed_request_headers(slice, &hs, &cfg, Some(Span { off: 5, len: 3 }), 1, Some(Span { off: 0, len: 4 })), Err(SecureError::ExpectationFailed));
        let mut fr = FramingState::new(&cfg);
        fr.header_pair(b"Host", b"a.example", 1);
        fr.header_pair(b"Expect", val, 1);
        fr.header_pair(b"Content-Length", b"5", 1);
        assert_eq!(fr.finish_framing(1, None), Err(SecureError::ExpectationFailed));
        // HTTP/1.0 also rejects unsupported Expect tokens.
        let mut fr10 = FramingState::new(&cfg);
        fr10.header_pair(b"Expect", val, 0);
        assert_eq!(fr10.finish_framing(0, None), Err(SecureError::ExpectationFailed));
    }
    // Valid Expect: 100-continue (single, case-insensitive, and comma-separated duplicate) succeeds.
    for val in [b"100-continue".as_slice(), b"100-CONTINUE", b"100-continue, 100-continue"] {
        let mut fr = FramingState::new(&cfg);
        fr.header_pair(b"Host", b"a.example", 1);
        fr.header_pair(b"Expect", val, 1);
        let meta = fr.finish(b"", None, None, 1, None).unwrap();
        assert!(meta.has_expect_100_continue());
        // RFC 9110 §10.1.1: HTTP/1.0 ignores 100-continue expectation.
        let mut fr10 = FramingState::new(&cfg);
        fr10.header_pair(b"Expect", val, 0);
        let meta10 = fr10.finish(b"", None, None, 0, None).unwrap();
        assert!(!meta10.has_expect_100_continue());
    }
    // Responses ignore Expect headers.
    let resp_raw = b"HTTP/1.1 200 OK\r\nExpect: custom\r\nContent-Length: 7\r\n\r\n";
    let resp_hs = [hdr_pair(resp_raw, b"Expect", b"custom"), hdr_pair(resp_raw, b"Content-Length", b"7")];
    assert_eq!(validate_response_headers(resp_raw, &resp_hs, &cfg, 1, Some(200)).unwrap().content_length, Some(7));
}
#[test]
fn transfer_encoding_lists_and_http10_framing_edge_cases() {
    use marbhttp_header_secure::FramingState;
    let strict = SecureConfig::new();
    let te_list = SecureConfig::new().with_allow_te_list(true);
    // Comma-separated TE lists: rejected under default config, accepted when ending in single chunked under allow_te_list.
    let raw_list = b"POST /up HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    let hs_list = [hdr_pair(raw_list, b"Host", b"a.example"), hdr_pair(raw_list, b"Transfer-Encoding", b"gzip, chunked")];
    assert_eq!(validate_request_headers_strict(raw_list, &hs_list, &strict, Some(find_sp(raw_list, b"/up")), 1, Some(find_sp(raw_list, b"POST"))), Err(SecureError::MalformedTransferEncoding));
    let m_ok = validate_request_headers_strict(raw_list, &hs_list, &te_list, Some(find_sp(raw_list, b"/up")), 1, Some(find_sp(raw_list, b"POST"))).unwrap();
    assert!(m_ok.is_chunked && m_ok.content_length.is_none());
    // Multi-line TE: gzip followed by chunked under allow_te_list must succeed, and fused scan must not reorder them.
    let raw_multi = b"POST /up HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n";
    let hs_multi = [hdr_pair(raw_multi, b"Host", b"a.example"), Header { name: Span { off: 36, len: 17 }, value: Span { off: 55, len: 4 } }, Header { name: Span { off: 61, len: 17 }, value: Span { off: 80, len: 7 } }];
    assert!(FramingState::_scan_fused_masked::<false>(raw_multi, &hs_multi, 0b111, 1, 0, &te_list).is_none());
    assert!(validate_preparsed_request_headers(raw_multi, &hs_multi, &te_list, Some(find_sp(raw_multi, b"/up")), 1, Some(find_sp(raw_multi, b"POST"))).unwrap().is_chunked);
    // Invalid TE lists under allow_te_list: chunked not final, duplicate chunked, missing chunked, empty token.
    for bad in [b"chunked, gzip".as_slice(), b"chunked, chunked", b"gzip", b"gzip, ", b", chunked"] {
        let mut fr = FramingState::new(&te_list);
        fr.header_pair(b"Host", b"a.example", 1);
        fr.header_pair(b"Transfer-Encoding", bad, 1);
        assert_eq!(fr.finish_framing(1, None), Err(SecureError::MalformedTransferEncoding));
    }
    // HTTP/1.0 framing edge cases: Transfer-Encoding is forbidden on HTTP/1.0 even with allow_te_list; missing Host is allowed.
    for cfg in [&strict, &te_list] {
        let mut fr = FramingState::new(cfg);
        fr.header_pair(b"Transfer-Encoding", b"chunked", 0);
        assert_eq!(fr.finish_framing(0, None), Err(SecureError::MalformedTransferEncoding));
        let mut fr_list = FramingState::new(cfg);
        fr_list.header_pair(b"Transfer-Encoding", b"gzip, chunked", 0);
        assert_eq!(fr_list.finish_framing(0, None), Err(SecureError::MalformedTransferEncoding));
    }
    let raw10 = b"POST /up HTTP/1.0\r\nContent-Length: 4\r\n\r\n";
    let hs10 = [hdr_pair(raw10, b"Content-Length", b"4")];
    let m10 = validate_request_headers_strict(raw10, &hs10, &strict, Some(find_sp(raw10, b"/up")), 0, Some(find_sp(raw10, b"POST"))).unwrap();
    assert_eq!((m10.content_length, m10.is_chunked, m10.host, m10.should_keep_alive_request(0)), (Some(4), false, None, false));
}
