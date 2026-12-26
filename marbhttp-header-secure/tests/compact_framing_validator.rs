//! Integration tests for static LUTs, compact stack containers, single-pass RFC codecs,
//! resumable framing, unified HTTP/1.1 encoding, strict RequestHead, and OutboundHeaderValidator.

use marbhttp_header_secure::auth::{parse_authorization, parse_challenges, AuthPayload, AuthScheme, Credentials};
use marbhttp_header_secure::binary_http::{write_http1_request, BinaryHttpError, OutboundHeaderValidator, OutboundMode, RequestMethod};
use marbhttp_header_secure::sfv::Item;
use marbhttp_header_secure::uri::{normalize_path, UriNormalizeError};
use marbhttp_header_secure::{
    _swar, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, validate_response_headers, Header, HeaderIndex, KnownHeader, SecureConfig, SecureError, SliceSink,
    Span, TE_TOKEN_CHARS, TOKEN_MAP,
};

#[test]
fn static_luts_and_swar_scanners() {
    assert_eq!(core::mem::size_of::<HeaderIndex>(), 80);
    assert_eq!(TOKEN_MAP, TE_TOKEN_CHARS);
    assert_eq!(*_swar::HEX_LOWER, *b"0123456789abcdef");
    assert_eq!(*_swar::HEX_UPPER, *b"0123456789ABCDEF");

    let sample = b"0123456789abcdef:value\r\nnext";
    assert_eq!(_swar::find_byte_swar(sample, b':'), Some(16));
    assert_eq!(_swar::find_colon_swar(sample, 0), Some(16));
    assert_eq!(_swar::find_byte_from_swar(sample, 17, b'v'), Some(17));
    assert_eq!(_swar::find_byte_from_swar(sample, 17, b'z'), None);
    assert_eq!(_swar::find_eol_swar(sample, 0), Some(22));
    assert_eq!(_swar::find_eol_swar(b"abcdefg\nrest", 0), Some(7));
    assert_eq!(_swar::find_eol_swar(b"no-eol-here-at-all", 0), None);
}

#[test]
fn header_index_80b_multi_slot_tracking() {
    let raw = b"Host: a.com\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n";
    let sp = |needle: &[u8]| {
        let off = raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32;
        Span { off, len: needle.len() as u32 }
    };
    let hs = [
        Header { name: sp(b"Host"), value: sp(b"a.com") },
        Header { name: sp(b"Set-Cookie"), value: sp(b"a=1") },
        Header { name: sp(b"Set-Cookie"), value: sp(b"b=2") },
        Header { name: sp(b"X-Forwarded-For"), value: sp(b"1.1.1.1") },
        Header { name: sp(b"X-Forwarded-For"), value: sp(b"2.2.2.2") },
    ];
    let idx = HeaderIndex::from_headers(raw, &hs);
    assert_eq!(idx.get(KnownHeader::Host, raw, &hs), Some(b"a.com".as_slice()));
    assert!(!idx.has_multiple(KnownHeader::Host));
    assert_eq!(idx.get(KnownHeader::SetCookie, raw, &hs), Some(b"a=1".as_slice()));
    assert!(idx.has_multiple(KnownHeader::SetCookie));
    assert_eq!(idx.get(KnownHeader::XForwardedFor, raw, &hs), Some(b"1.1.1.1".as_slice()));
    assert!(idx.has_multiple(KnownHeader::XForwardedFor));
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
    let mut buf = [0u8; 1024];
    let mut sink = SliceSink::new(&mut buf);
    item.encode(&mut sink).unwrap();
    let out = sink.as_slice();
    // Last-wins deduplication: k00=100, k19=119, k39=139, and each key appears once.
    assert!(out.windows(8).any(|w| w == b";k00=100"));
    assert!(!out.windows(6).any(|w| w == b";k00=0"));
    assert!(out.windows(8).any(|w| w == b";k19=119"));
    assert!(out.windows(8).any(|w| w == b";k39=139"));
    assert_eq!(out.iter().filter(|&&b| b == b';').count(), 40);

    // Direct Params::encode with >=4 params and no duplicates.
    let item2 = Item::parse(b"1;a=1;b=2;c=3;d=4;e=5").unwrap();
    let mut s2_buf = [0u8; 64];
    let mut s2 = SliceSink::new(&mut s2_buf);
    item2.params.encode(&mut s2).unwrap();
    assert_eq!(s2.as_slice(), b";a=1;b=2;c=3;d=4;e=5");
}

#[test]
fn auth_cached_and_fallback_param_iter() {
    fn find_val<'a>(mut it: marbhttp_header_secure::auth::AuthParamIter<'a>, key: &[u8]) -> Option<&'a [u8]> {
        it.find_map(|r| {
            let p = r.unwrap();
            (p.name == key).then_some(p.value)
        })
    }

    // <= 8 params (served from inline ParamSpan cache)
    let hdr8 = b"Digest username=\"alice\", realm=\"r\", nonce=\"n\", uri=\"/\", response=\"00\", qop=auth, nc=00000001, cnonce=\"c\"";
    let Credentials::Digest(it) = parse_authorization(hdr8).unwrap() else {
        panic!("expected Digest");
    };
    let copy_it = it;
    assert_eq!(it.count(), 8);
    assert_eq!(find_val(copy_it, b"username"), Some(b"alice".as_slice()));
    assert_eq!(find_val(copy_it, b"cnonce"), Some(b"c".as_slice()));
    assert_eq!(find_val(copy_it, b"qop"), Some(b"auth".as_slice()));

    // > 8 params (exceeds 8-slot cache -> falls back cleanly)
    let hdr10 = b"Digest p1=v1, p2=\"v2\", p3=v3, p4=v4, p5=v5, p6=v6, p7=v7, p8=v8, p9=\"v9\", p10=v10";
    let Credentials::Digest(it10) = parse_authorization(hdr10).unwrap() else {
        panic!("expected Digest");
    };
    assert_eq!(it10.count(), 10);
    assert_eq!(find_val(it10, b"p1"), Some(b"v1".as_slice()));
    assert_eq!(find_val(it10, b"p9"), Some(b"v9".as_slice()));
    assert_eq!(find_val(it10, b"p10"), Some(b"v10".as_slice()));

    // ChallengeIter with > 8 params
    let www = b"Bearer a=1, b=2, c=3, d=4, e=5, f=6, g=7, h=8, i=9, j=\"10\"";
    let mut challenges = parse_challenges(www);
    let ch = challenges.next().unwrap().unwrap();
    assert_eq!(ch.scheme, AuthScheme::Bearer);
    let AuthPayload::Params(params) = ch.payload else {
        panic!("expected Params challenge");
    };
    assert_eq!(params.count(), 10);
    assert_eq!(find_val(params, b"j"), Some(b"10".as_slice()));
}

#[test]
fn uri_normalize_path_resumes_past_64_segments_without_reparse() {
    // Prefix-overflow: 70 clean segments followed by a dot segment.
    let mut input = [0u8; 512];
    let mut pos = 0usize;
    for _ in 0..70 {
        input[pos..pos + 3].copy_from_slice(b"/s1");
        pos += 3;
    }
    input[pos..pos + 6].copy_from_slice(b"/../ok");
    pos += 6;
    let mut out = [0u8; 512];
    let mut sink = SliceSink::new(&mut out);
    normalize_path(&input[..pos], &mut sink).unwrap();
    let res = sink.as_slice();
    assert!(res.ends_with(b"/s1/ok"));
    assert_eq!(res.len(), 69 * 3 + 3);

    // Loop-overflow: dot segment early, then 70 more segments, then `..`.
    let mut input2 = [0u8; 512];
    let mut pos2 = 0usize;
    input2[..7].copy_from_slice(b"/a/../b");
    pos2 += 7;
    for _ in 0..70 {
        input2[pos2..pos2 + 3].copy_from_slice(b"/s2");
        pos2 += 3;
    }
    input2[pos2..pos2 + 7].copy_from_slice(b"/../end");
    pos2 += 7;
    let mut out2 = [0u8; 512];
    let mut sink2 = SliceSink::new(&mut out2);
    normalize_path(&input2[..pos2], &mut sink2).unwrap();
    let res2 = sink2.as_slice();
    assert!(res2.starts_with(b"/b/s2"));
    assert!(res2.ends_with(b"/s2/end"));
    assert_eq!(res2.len(), 2 + 69 * 3 + 4);

    // >256 depth still fails with PathTooDeep.
    let mut deep = [0u8; 800];
    let mut dp = 0usize;
    for _ in 0..260 {
        deep[dp..dp + 2].copy_from_slice(b"/a");
        dp += 2;
    }
    let mut out3 = [0u8; 800];
    let mut sink3 = SliceSink::new(&mut out3);
    assert_eq!(normalize_path(&deep[..dp], &mut sink3), Err(UriNormalizeError::PathTooDeep));
}

#[test]
fn resumable_framing_handoff_parity() {
    // Request where fast scan validates early headers (Host, User-Agent, Accept) and then hits
    // slow-path headers (Transfer-Encoding: chunked, Expect: 100-continue, Upgrade: h2c).
    let raw = b"POST /upload HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: test\r\nAccept: */*\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    let sp = |needle: &[u8]| {
        let off = raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32;
        Span { off, len: needle.len() as u32 }
    };
    let hs = [
        Header { name: sp(b"Host"), value: sp(b"api.example.com") },
        Header { name: sp(b"User-Agent"), value: sp(b"test") },
        Header { name: sp(b"Accept"), value: sp(b"*/*") },
        Header { name: sp(b"Expect"), value: sp(b"100-continue") },
        Header { name: sp(b"Transfer-Encoding"), value: sp(b"chunked") },
    ];
    let cfg = SecureConfig::new();
    let m1 = validate_request_headers_strict(raw, &hs, &cfg, Some(sp(b"/upload")), 1, Some(sp(b"POST"))).unwrap();
    let m2 = validate_preparsed_request_headers(raw, &hs, &cfg, Some(sp(b"/upload")), 1, Some(sp(b"POST"))).unwrap();
    assert_eq!(m1, m2);
    assert!(m1.is_chunked);
    assert!(m1.expect_100_continue);
    assert_eq!(m1.host, Some(sp(b"api.example.com")));

    // Response with early normal headers then 204 + Content-Length (hits fast-scan completion -> resume for error)
    let rraw = b"HTTP/1.1 204 No Content\r\nServer: mh\r\nContent-Length: 5\r\n\r\n";
    let rsp = |needle: &[u8]| {
        let off = rraw.windows(needle.len()).position(|w| w == needle).unwrap() as u32;
        Span { off, len: needle.len() as u32 }
    };
    let rhs = [Header { name: rsp(b"Server"), value: rsp(b"mh") }, Header { name: rsp(b"Content-Length"), value: rsp(b"5") }];
    assert_eq!(validate_response_headers(rraw, &rhs, &cfg, 1, Some(204)), Err(SecureError::UnexpectedBody));
    assert_eq!(validate_preparsed_response_headers(rraw, &rhs, &cfg, 1, Some(204)), Err(SecureError::UnexpectedBody));
}

#[test]
fn write_http1_block_large_multi_cookie_no_truncation() {
    let mut raw = [0u8; 2048];
    let mut pos = 0usize;
    let mut add = |s: &[u8]| {
        let off = pos as u32;
        raw[pos..pos + s.len()].copy_from_slice(s);
        pos += s.len();
        Span { off, len: s.len() as u32 }
    };
    let m = add(b"GET");
    let p = add(b"/cookies");
    let a = add(b"example.com");
    let c_name = add(b"cookie");
    let v_chunk = [b'x'; 400];
    let v1 = add(&v_chunk);
    let v2 = add(&v_chunk);
    let v3 = add(&v_chunk);
    let reg = [Header { name: c_name, value: v1 }, Header { name: c_name, value: v2 }, Header { name: c_name, value: v3 }];
    let mut out = [0u8; 2048];
    let mut sink = SliceSink::new(&mut out);
    write_http1_request(m, Some(a), Some(p), None, &reg, &raw[..pos], &mut sink).unwrap();
    let wire = sink.as_slice();
    // 3 * 400 + 2 * 2 ("; ") = 1204 bytes of cookie value, no truncation!
    let expected_prefix = b"GET /cookies HTTP/1.1\r\nhost: example.com\r\ncookie: ";
    assert!(wire.starts_with(expected_prefix));
    assert!(wire.ends_with(b"\r\n\r\n"));
    let cookie_val = &wire[expected_prefix.len()..wire.len() - 4];
    assert_eq!(cookie_val.len(), 1204);
    assert_eq!(&cookie_val[400..402], b"; ");
    assert_eq!(&cookie_val[802..804], b"; ");
}

#[test]
fn outbound_header_validator_streaming_matrix() {
    let cfg = SecureConfig::new().with_allow_extended_connect(true);

    // 1. Standard request with pseudo-headers in non-canonical order, priority, capsule-protocol, and provenance flags.
    let mut req = OutboundHeaderValidator::new(OutboundMode::Request);
    req.push(b":path", b"/stream", &cfg).unwrap();
    req.push(b":method", b"POST", &cfg).unwrap();
    req.push(b":scheme", b"https", &cfg).unwrap();
    req.push(b":authority", b"example.com", &cfg).unwrap();
    req.push_regular(b"host", b"EXAMPLE.COM", false, false, &cfg).unwrap();
    req.push_regular(b"content-length", b"42", false, false, &cfg).unwrap();
    req.push_regular(b"priority", b"u=1, i", true, false, &cfg).unwrap();
    req.push_regular(b"capsule-protocol", b"?1", true, false, &cfg).unwrap();
    req.push_regular(b"x-custom", b"ok", true, false, &cfg).unwrap();
    let summary = req.finish(&cfg).unwrap();
    assert_eq!(summary.method, Some(RequestMethod::Other));
    assert_eq!(summary.status, None);
    assert_eq!(summary.content_length, Some(42));
    assert_eq!(summary.header_count, 9);
    assert!(!summary.is_extended_connect);
    assert!(summary.has_priority);
    assert!(summary.has_capsule_protocol);
    assert!(summary.total_list_size > 9 * 32);

    // 2. Extended CONNECT
    let mut ext = OutboundHeaderValidator::new(OutboundMode::Request);
    ext.push(b":method", b"CONNECT", &cfg).unwrap();
    ext.push(b":protocol", b"websocket", &cfg).unwrap();
    ext.push(b":scheme", b"https", &cfg).unwrap();
    ext.push(b":authority", b"ws.example.com", &cfg).unwrap();
    ext.push(b":path", b"/chat", &cfg).unwrap();
    let ext_sum = ext.finish(&cfg).unwrap();
    assert_eq!(ext_sum.method, Some(RequestMethod::Connect));
    assert!(ext_sum.is_extended_connect);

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
    let tsum = trl.finish(&cfg).unwrap();
    assert_eq!(tsum.header_count, 3);
}

#[cfg(feature = "alloc")]
mod alloc_tests {
    extern crate alloc;
    use alloc::{format, vec::Vec};
    use marbhttp_header_secure::binary_http::FieldBlock;
    use marbhttp_header_secure::{encode_http1_request_head_map, encode_http1_response_head_map, Entry, Header, HeaderMap, KnownHeader, RequestHead, SecureConfig, SecureError, Span};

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
        assert!(m.is_empty());
        assert!(!m.contains_key(KnownHeader::Host));
        assert!(!m.contains_key("x-one"));
        m.insert(KnownHeader::Host, b"b.example").unwrap();
        assert_eq!(m.get(KnownHeader::Host), Some(b"b.example".as_slice()));

        // extend_from_headers with >64 headers
        let mut raw = Vec::new();
        let mut hs = Vec::new();
        for i in 0..80 {
            let n = format!("X-Hdr-{i}");
            let v = format!("val-{i}");
            let no = raw.len() as u32;
            raw.extend_from_slice(n.as_bytes());
            let vo = raw.len() as u32;
            raw.extend_from_slice(v.as_bytes());
            hs.push(Header { name: Span { off: no, len: n.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
        }
        m.extend_from_headers(&raw, &hs).unwrap();
        assert_eq!(m.len(), 81);
        assert_eq!(m.get("x-hdr-79"), Some(b"val-79".as_slice()));

        // OccupiedEntry::insert churn triggering arena compaction on custom key
        let mut churn = HeaderMap::new();
        churn.insert("X-Churn", b"init").unwrap();
        for i in 0..120 {
            let big = format!("value-{i:04}-payload-for-compaction");
            if let Entry::Occupied(mut occ) = churn.entry("X-Churn") {
                occ.insert(big.as_bytes()).unwrap();
            } else {
                panic!("expected occupied entry");
            }
        }
        assert_eq!(churn.get("x-churn"), Some(b"value-0119-payload-for-compaction".as_slice()));
    }

    #[test]
    fn request_and_response_head_builder_append_with_and_into_headers() {
        use marbhttp_header_secure::ResponseHead;

        let mut custom_map = HeaderMap::new();
        custom_map.insert(KnownHeader::Host, b"replaced.example").unwrap();

        let req =
            RequestHead::new(b"GET", b"/items").unwrap().header(KnownHeader::Host, b"initial.example").unwrap().with_headers(custom_map).append_header(b"x-tag", b"one").unwrap().append_header(b"x-tag", b"two").unwrap();
        let req_headers = req.into_headers();
        assert_eq!(req_headers.get(KnownHeader::Host), Some(b"replaced.example".as_slice()));
        let tags: Vec<&[u8]> = req_headers.get_all(b"x-tag").collect();
        assert_eq!(tags, alloc::vec![b"one".as_slice(), b"two".as_slice()]);

        let mut resp_map = HeaderMap::new();
        resp_map.insert(KnownHeader::Server, b"mh").unwrap();
        let resp = ResponseHead::new(200).unwrap().with_headers(resp_map).append_header(KnownHeader::SetCookie, b"a=1").unwrap().append_header(KnownHeader::SetCookie, b"b=2").unwrap();
        let resp_headers = resp.into_headers();
        assert_eq!(resp_headers.get(KnownHeader::Server), Some(b"mh".as_slice()));
        let cookies: Vec<&[u8]> = resp_headers.get_all(KnownHeader::SetCookie).collect();
        assert_eq!(cookies, alloc::vec![b"a=1".as_slice(), b"b=2".as_slice()]);
    }

    #[test]
    fn binary_http_macro_heads_methods_and_http1_translation() {
        use marbhttp_header_secure::binary_http::{RequestMethod, ValidationProvenance};
        use marbhttp_header_secure::SliceSink;

        struct MockScratch {
            buf: Vec<u8>,
            hdrs: Vec<Header>,
        }
        impl MockScratch {
            fn from_pairs(pairs: &[(&[u8], &[u8])]) -> Self {
                let (mut buf, mut hdrs) = (Vec::new(), Vec::with_capacity(pairs.len()));
                for &(n, v) in pairs {
                    let no = buf.len() as u32;
                    buf.extend_from_slice(n);
                    let vo = buf.len() as u32;
                    buf.extend_from_slice(v);
                    hdrs.push(Header { name: Span { off: no, len: n.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
                }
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
        assert_eq!(req.effective_host(&sc), Some(b"auth.example".as_slice()));
        assert_eq!(req.regular_headers(&sc).len(), 2);
        assert_eq!(req.request_method(&sc), RequestMethod::Head);
        let mut raw = [0u8; 256];
        let mut sink = SliceSink::new(&mut raw);
        req.write_http1(&sc, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"HEAD /v1 HTTP/1.1\r\nhost: AUTH.EXAMPLE\r\nx-id: 7\r\n\r\n");
        let mut verified = Vec::new();
        let outcome = req.to_verified_http1(&sc, &cfg, &mut verified).unwrap();
        assert_eq!(verified.as_slice(), sink.as_slice());
        assert_eq!(outcome.header_count, 2);

        // Request with only host (no :authority): effective_host falls back to host.
        let sc_host = MockScratch::from_pairs(&[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b"host", b"fallback.example")]);
        let req_host = validate_mock_req(&sc_host, &cfg).unwrap();
        assert_eq!(req_host.effective_host(&sc_host), Some(b"fallback.example".as_slice()));
        assert_eq!(req_host.request_method(&sc_host), RequestMethod::Other);

        // Extended CONNECT rejects write_http1 and to_verified_http1 with InvalidPseudoHeader.
        let sc_ext = MockScratch::from_pairs(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"ws.example"), (b":path", b"/ws")]);
        let req_ext = validate_mock_req(&sc_ext, &cfg).unwrap();
        assert_eq!(req_ext.request_method(&sc_ext), RequestMethod::Connect);
        assert_eq!(req_ext.write_http1(&sc_ext, &mut Vec::new()), Err(MockErr::InvalidPseudoHeader));
        assert_eq!(req_ext.to_verified_http1(&sc_ext, &cfg, &mut Vec::new()), Err(MockErr::InvalidPseudoHeader));

        // Response regular_headers and write_http1.
        let sc_resp = MockScratch::from_pairs(&[(b":status", b"200"), (b"content-length", b"5"), (b"x-r", b"ok")]);
        let resp = validate_mock_resp(&sc_resp, &cfg).unwrap();
        assert_eq!(resp.regular_headers(&sc_resp).len(), 2);
        let mut rwire = [0u8; 128];
        let mut rsink = SliceSink::new(&mut rwire);
        resp.write_http1(&sc_resp, &mut rsink).unwrap();
        assert_eq!(rsink.as_slice(), b"HTTP/1.1 200 \r\ncontent-length: 5\r\nx-r: ok\r\n\r\n");

        // Trailers helper sanity.
        let sc_trl = MockScratch::from_pairs(&[(b"x-checksum", b"abc")]);
        assert!(validate_mock_trailers(&sc_trl, &cfg).is_ok());
    }

    #[test]
    fn field_block_lazy_inline_clear_and_clone() {
        let empty = FieldBlock::new();
        let empty_clone = empty.clone();
        assert!(empty.is_empty() && empty_clone.is_empty());

        let mut fb = FieldBlock::new();
        fb.push(b"host", b"example.com");
        fb.push(b"x-a", b"1");
        let cloned = fb.clone();
        assert_eq!(cloned.len(), 2);
        assert_eq!(cloned.get(0), Some((b"host".as_slice(), b"example.com".as_slice())));

        fb.clear();
        assert!(fb.is_empty());
        fb.push(b"x-reused", b"yes");
        assert_eq!(fb.get(0), Some((b"x-reused".as_slice(), b"yes".as_slice())));

        // Spill past inline slab and clone
        let big = [b'a'; 1500];
        fb.push(b"x-big", &big);
        let spilled_clone = fb.clone();
        assert_eq!(spilled_clone.len(), 2);
        assert_eq!(spilled_clone.get(1).unwrap().1.len(), 1500);
    }

    #[test]
    fn request_head_strict_target_validation_and_unified_map_encode() {
        // Strict rejections
        assert_eq!(RequestHead::new(b"GET", b"//evil.com").unwrap_err(), SecureError::MalformedRequestTarget);
        assert_eq!(RequestHead::new(b"GET", b"*").unwrap_err(), SecureError::MalformedRequestTarget);
        assert_eq!(RequestHead::new(b"CONNECT", b"/path").unwrap_err(), SecureError::MalformedRequestTarget);
        assert_eq!(RequestHead::new(b"GET", b"relative-no-slash").unwrap_err(), SecureError::MalformedRequestTarget);

        // Strict valid forms
        assert!(RequestHead::new(b"OPTIONS", b"*").is_ok());
        assert!(RequestHead::new(b"CONNECT", b"tunnel.example:443").is_ok());
        assert!(RequestHead::new(b"GET", b"http://example.com/a?b=1").is_ok());

        // Map encode fallback path (underscore header with strict_no_underscores=false)
        let mut m = HeaderMap::new();
        m.insert(KnownHeader::Host, b"example.com").unwrap();
        m.insert("X_Under", b"1").unwrap();
        let cfg = SecureConfig::new().with_strict_no_underscores(false);
        let mut out = Vec::new();
        let n = encode_http1_request_head_map(b"GET", b"/ok", &m, &cfg, &mut out).unwrap();
        assert_eq!(&out[..n], b"GET /ok HTTP/1.1\r\nhost: example.com\r\nX_Under: 1\r\n\r\n");

        let mut resp_map = HeaderMap::new();
        resp_map.insert("X_Under", b"1").unwrap();
        out.clear();
        let rn = encode_http1_response_head_map(200, &resp_map, &cfg, &mut out).unwrap();
        assert_eq!(&out[..rn], b"HTTP/1.1 200 OK\r\nX_Under: 1\r\n\r\n");
    }

    #[test]
    fn sanitize_hop_by_hop_strips_proxy_auth_and_protects_forwarding_and_framing() {
        use marbhttp_header_secure::ResponseHead;

        let mut req = RequestHead::new(b"GET", b"/api").unwrap();
        req.headers_mut().insert(KnownHeader::Host, b"origin.example").unwrap();
        req.headers_mut().insert(KnownHeader::ContentLength, b"12").unwrap();
        req.headers_mut().insert(KnownHeader::Authorization, b"Bearer secret").unwrap();
        req.headers_mut().insert(KnownHeader::Forwarded, b"for=192.0.2.1;proto=https").unwrap();
        req.headers_mut().insert(KnownHeader::XForwardedFor, b"192.0.2.1").unwrap();
        req.headers_mut().insert(KnownHeader::XForwardedHost, b"edge.example").unwrap();
        req.headers_mut().insert(KnownHeader::XForwardedProto, b"https").unwrap();
        req.headers_mut().insert(KnownHeader::ProxyAuthorization, b"Basic dXNlcjpwYXNz").unwrap();
        req.headers_mut().insert(KnownHeader::ProxyAuthenticate, b"Basic realm=\"proxy\"").unwrap();
        req.headers_mut().insert("Keep-Alive", b"timeout=5").unwrap();
        req.headers_mut().insert("Proxy-Connection", b"keep-alive").unwrap();
        req.headers_mut().insert("X-Hop-Custom", b"drop-me").unwrap();
        req.headers_mut().insert("X-Keep-Custom", b"stay").unwrap();
        req.headers_mut().insert(KnownHeader::Connection, b"keep-alive, X-Hop-Custom, Host, Content-Length, Authorization, Forwarded, X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto").unwrap();

        req.sanitize_hop_by_hop(false);

        // Hop-by-hop + Proxy-Auth* + custom nominated header must be stripped.
        assert!(!req.headers().contains_key(KnownHeader::Connection));
        assert!(!req.headers().contains_key("Keep-Alive"));
        assert!(!req.headers().contains_key("Proxy-Connection"));
        assert!(!req.headers().contains_key(KnownHeader::ProxyAuthorization));
        assert!(!req.headers().contains_key(KnownHeader::ProxyAuthenticate));
        assert!(!req.headers().contains_key("X-Hop-Custom"));

        // Protected framing, auth, and forwarding headers must survive Connection nomination.
        assert_eq!(req.headers().get(KnownHeader::Host), Some(b"origin.example".as_slice()));
        assert_eq!(req.headers().get(KnownHeader::ContentLength), Some(b"12".as_slice()));
        assert_eq!(req.headers().get(KnownHeader::Authorization), Some(b"Bearer secret".as_slice()));
        assert_eq!(req.headers().get(KnownHeader::Forwarded), Some(b"for=192.0.2.1;proto=https".as_slice()));
        assert_eq!(req.headers().get(KnownHeader::XForwardedFor), Some(b"192.0.2.1".as_slice()));
        assert_eq!(req.headers().get(KnownHeader::XForwardedHost), Some(b"edge.example".as_slice()));
        assert_eq!(req.headers().get(KnownHeader::XForwardedProto), Some(b"https".as_slice()));
        assert_eq!(req.headers().get("X-Keep-Custom"), Some(b"stay".as_slice()));

        // ResponseHead also unconditionally strips Proxy-Authenticate / Proxy-Authorization.
        let mut resp = ResponseHead::new(200).unwrap();
        resp.headers_mut().insert(KnownHeader::ProxyAuthenticate, b"Basic realm=\"corp\"").unwrap();
        resp.headers_mut().insert(KnownHeader::ProxyAuthorization, b"Basic abc").unwrap();
        resp.headers_mut().insert(KnownHeader::ContentLength, b"4").unwrap();
        resp.headers_mut().insert(KnownHeader::Connection, b"Content-Length, X-Resp-Hop").unwrap();
        resp.headers_mut().insert("X-Resp-Hop", b"bye").unwrap();
        resp.sanitize_hop_by_hop(false);
        assert!(!resp.headers().contains_key(KnownHeader::ProxyAuthenticate));
        assert!(!resp.headers().contains_key(KnownHeader::ProxyAuthorization));
        assert!(!resp.headers().contains_key(KnownHeader::Connection));
        assert!(!resp.headers().contains_key("X-Resp-Hop"));
        assert_eq!(resp.headers().get(KnownHeader::ContentLength), Some(b"4".as_slice()));
    }
}

#[test]
fn hop_by_hop_and_protected_target_predicates_nostd() {
    use marbhttp_header_secure::{is_hop_by_hop_header, is_hop_by_hop_known, is_protected_connection_target, is_protected_forwarding_header};

    for kh in [KnownHeader::Connection, KnownHeader::ProxyAuthenticate, KnownHeader::ProxyAuthorization, KnownHeader::Te, KnownHeader::Trailer, KnownHeader::TransferEncoding, KnownHeader::Upgrade] {
        assert!(is_hop_by_hop_known(kh));
        assert!(is_hop_by_hop_header(kh.as_bytes()));
    }
    assert!(is_hop_by_hop_header(b"Keep-Alive"));
    assert!(is_hop_by_hop_header(b"Proxy-Connection"));
    assert!(is_hop_by_hop_header(b"Proxy-Authenticate"));
    assert!(is_hop_by_hop_header(b"PROXY-AUTHORIZATION"));
    assert!(!is_hop_by_hop_known(KnownHeader::Host));
    assert!(!is_hop_by_hop_header(b"Authorization"));

    for name in [b"Forwarded".as_slice(), b"x-forwarded-for", b"X-FORWARDED-HOST", b"X-Forwarded-Proto"] {
        assert!(is_protected_forwarding_header(name));
        assert!(is_protected_connection_target(name));
    }
    for name in [b"Host".as_slice(), b"Content-Length", b"Authorization"] {
        assert!(!is_protected_forwarding_header(name));
        assert!(is_protected_connection_target(name));
    }
    assert!(!is_protected_connection_target(b"X-Custom-Hop"));
    assert!(!is_protected_connection_target(b"Keep-Alive"));
}

#[test]
fn swar_canonical_helper_exports() {
    assert!(_swar::is_standard_method(b"GET"));
    assert!(_swar::is_standard_method(b"CONNECT"));
    assert!(_swar::is_standard_method(b"OPTIONS"));
    assert!(!_swar::is_standard_method(b"get"));
    assert!(!_swar::is_standard_method(b"PURGE"));

    assert_eq!(_swar::te_list_line(b"gzip, chunked"), Some(true));
    assert_eq!(_swar::te_list_line(b"chunked"), Some(true));
    assert_eq!(_swar::te_list_line(b"gzip"), Some(false));
    assert_eq!(_swar::te_list_line(b"chunked, gzip"), None);
    assert_eq!(_swar::te_list_line(b""), None);

    assert!(_swar::no_body_status(100));
    assert!(_swar::no_body_status(199));
    assert!(_swar::no_body_status(204));
    assert!(_swar::no_body_status(304));
    assert!(!_swar::no_body_status(200));
    assert!(!_swar::no_body_status(404));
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
    assert_eq!(RequestMethod::from_bytes(b"HEAD"), RequestMethod::Head);
    assert_eq!(RequestMethod::from_bytes(b"CONNECT"), RequestMethod::Connect);
    assert_eq!(RequestMethod::from_bytes(b"GET"), RequestMethod::Other);
    assert_eq!(RequestMethod::from_bytes(b"POST"), RequestMethod::Other);
    assert_eq!(RequestMethod::from_bytes(b"head"), RequestMethod::Other);
    assert_eq!(RequestMethod::from_bytes(b""), RequestMethod::Other);

    let cfg = SecureConfig::new();
    let mut req = OutboundHeaderValidator::new(OutboundMode::Request);
    req.push_with_provenance(b":method", b"HEAD", false, false, &cfg).unwrap();
    req.push_with_provenance(b":scheme", b"https", false, false, &cfg).unwrap();
    req.push_with_provenance(b":authority", b"api.example", false, false, &cfg).unwrap();
    req.push_with_provenance(b":path", b"/ping", false, false, &cfg).unwrap();
    req.push_with_provenance(b"x-fast", b"ok", true, false, &cfg).unwrap();
    req.push_with_provenance(b"x-checked", b"val", false, false, &cfg).unwrap();
    assert_eq!(req.header_count(), 6);
    assert!(req.total_list_size() > 6 * 32);
    let sum = req.finish(&cfg).unwrap();
    assert_eq!(sum.method, Some(RequestMethod::Head));

    let mut trl = OutboundHeaderValidator::new(OutboundMode::Trailers);
    trl.push_with_provenance(b"grpc-status", b"0", false, true, &cfg).unwrap();
    assert_eq!(trl.push_with_provenance(b"connection", b"close", false, false, &cfg), Err(BinaryHttpError::ForbiddenHeader));
    assert!(trl.finish(&cfg).is_ok());
}

#[test]
fn header_index_get_span_and_connection_signals_has_upgrade() {
    let raw = b"Host: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n";
    let sp = |needle: &[u8]| {
        let off = raw.windows(needle.len()).position(|w| w == needle).unwrap() as u32;
        Span { off, len: needle.len() as u32 }
    };
    let hs = [Header { name: sp(b"Host"), value: sp(b"example.com") }, Header { name: sp(b"Connection"), value: sp(b"keep-alive, Upgrade") }, Header { name: sp(b"Upgrade"), value: sp(b"websocket") }];
    let idx = HeaderIndex::from_headers(raw, &hs);
    assert_eq!(idx.get_span(KnownHeader::Host, raw, &hs), Some(sp(b"example.com")));
    assert_eq!(idx.get_span(KnownHeader::Upgrade, raw, &hs), Some(sp(b"websocket")));
    assert_eq!(idx.get_span(KnownHeader::Cookie, raw, &hs), None);

    // Overflow slot (>= 254) lookup via get_span.
    let mut many = [Header { name: sp(b"Host"), value: sp(b"example.com") }; 256];
    many[255] = Header { name: sp(b"Upgrade"), value: sp(b"websocket") };
    let idx_many = HeaderIndex::from_headers(raw, &many);
    assert_eq!(idx_many.get_span(KnownHeader::Upgrade, raw, &many), Some(sp(b"websocket")));

    // ConnectionSignals::has_upgrade on upgrade vs non-upgrade requests.
    let cfg = SecureConfig::new();
    let meta_up = validate_request_headers_strict(raw, &hs, &cfg, None, 1, None).unwrap();
    assert!(meta_up.connection.has_upgrade());
    assert!(meta_up.connection.has_keep_alive());
    assert!(!meta_up.connection.has_close());

    let raw_no_up = b"Host: example.com\r\nConnection: close\r\n\r\n";
    let sp2 = |needle: &[u8]| {
        let off = raw_no_up.windows(needle.len()).position(|w| w == needle).unwrap() as u32;
        Span { off, len: needle.len() as u32 }
    };
    let hs_no_up = [Header { name: sp2(b"Host"), value: sp2(b"example.com") }, Header { name: sp2(b"Connection"), value: sp2(b"close") }];
    let meta_no_up = validate_request_headers_strict(raw_no_up, &hs_no_up, &cfg, None, 1, None).unwrap();
    assert!(!meta_no_up.connection.has_upgrade());
    assert!(meta_no_up.connection.has_close());
}
