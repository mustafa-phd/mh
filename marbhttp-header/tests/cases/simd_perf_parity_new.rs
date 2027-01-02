use crate::tiers::with_all_tiers;
use core::mem::MaybeUninit;
use marbhttp_header::range::{parse_byte_ranges_into, ByteRangeSpec};
use marbhttp_header::span::{
    parse_request_secure, parse_requests_batch, parse_requests_batch_uninit, parse_requests_batch_uninit_with_offsets, parse_requests_secure_batch, parse_requests_secure_batch_uninit,
    parse_requests_secure_batch_uninit_with_offsets, parse_response_secure, parse_responses_batch, parse_responses_batch_uninit, parse_responses_batch_uninit_with_offsets, parse_responses_secure_batch,
    parse_responses_secure_batch_uninit, parse_responses_secure_batch_uninit_with_offsets, Error, RequestN, ResponseN, SecureConfig, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus,
};
use marbhttp_header::uri::{parse_target_bytes, TargetForm};

#[test]
fn uninit_batch_apis_match_initialized_across_all_tiers() {
    let req_batch = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n\
POST /api/v1/items?page=2 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\nUser-Agent: marb/1.0\r\n\r\n\
GET /short HTTP/1.1\r\nHost: b.io\r\n\r\n\
GET /partial HTTP/1.1\r\nHost: inc";

    let resp_batch = b"HTTP/1.1 200 OK\r\n\r\n\
HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n\
HTTP/1.1 500 Internal Server Error\r\nContent-Length: 12\r\nX-Trace-Id: abcdef0123456789\r\n\r\n\
HTTP/1.1 204 No Content\r\n\r\n\
HTTP/1.1 200 OK\r\nTrunc";

    let cfg = SecureConfig::default();

    with_all_tiers("uninit_batch_apis", || {
        // 1. Normal requests batch
        let mut init_reqs: [RequestN<16>; 4] = core::array::from_fn(|_| RequestN::default());
        let (init_n, init_consumed) = parse_requests_batch(req_batch, &mut init_reqs).unwrap();
        assert_eq!(init_n, 3);

        let mut uninit_reqs = [const { MaybeUninit::<RequestN<16>>::uninit() }; 4];
        let (u_reqs, u_consumed) = parse_requests_batch_uninit(req_batch, &mut uninit_reqs).unwrap();
        assert_eq!((u_reqs.len(), u_consumed), (init_n, init_consumed));
        for i in 0..init_n {
            assert_eq!(u_reqs[i].count, init_reqs[i].count);
            assert_eq!(u_reqs[i].method, init_reqs[i].method);
            assert_eq!(u_reqs[i].path, init_reqs[i].path);
        }

        let mut uninit_reqs_off = [const { MaybeUninit::<RequestN<16>>::uninit() }; 4];
        let mut offsets = [0usize; 4];
        let (u_reqs2, u_consumed2) = parse_requests_batch_uninit_with_offsets(req_batch, &mut uninit_reqs_off, &mut offsets).unwrap();
        assert_eq!((u_reqs2.len(), u_consumed2), (init_n, init_consumed));
        assert_eq!(offsets[0], 0);
        assert!(offsets[1] > 0 && offsets[2] > offsets[1]);

        // 2. Secure requests batch
        let mut init_sreqs: [RequestN<16>; 4] = core::array::from_fn(|_| RequestN::default());
        let mut s_out1: [Option<SecureOutcome>; 4] = [None; 4];
        let (sn, sc) = parse_requests_secure_batch(req_batch, &mut init_sreqs, &mut s_out1, &cfg).unwrap();
        assert_eq!(sn, 3);

        let mut uninit_sreqs = [const { MaybeUninit::<RequestN<16>>::uninit() }; 4];
        let mut s_out2: [Option<SecureOutcome>; 4] = [None; 4];
        let (u_sreqs, u_sc) = parse_requests_secure_batch_uninit(req_batch, &mut uninit_sreqs, &mut s_out2, &cfg).unwrap();
        assert_eq!((u_sreqs.len(), u_sc), (sn, sc));
        assert_eq!(s_out2[..3], s_out1[..3]);

        let mut uninit_sreqs_off = [const { MaybeUninit::<RequestN<16>>::uninit() }; 4];
        let mut s_out3: [Option<SecureOutcome>; 4] = [None; 4];
        let mut soffsets = [0usize; 4];
        let (u_sreqs2, u_sc2) = parse_requests_secure_batch_uninit_with_offsets(req_batch, &mut uninit_sreqs_off, &mut s_out3, &mut soffsets, &cfg).unwrap();
        assert_eq!((u_sreqs2.len(), u_sc2), (sn, sc));
        assert_eq!(soffsets[..3], offsets[..3]);

        // 3. Normal responses batch
        let mut init_resps: [ResponseN<16>; 6] = core::array::from_fn(|_| ResponseN::default());
        let (rn, rc) = parse_responses_batch(resp_batch, &mut init_resps).unwrap();
        assert_eq!(rn, 4);

        let mut uninit_resps = [const { MaybeUninit::<ResponseN<16>>::uninit() }; 6];
        let (u_resps, u_rc) = parse_responses_batch_uninit(resp_batch, &mut uninit_resps).unwrap();
        assert_eq!((u_resps.len(), u_rc), (rn, rc));
        for i in 0..rn {
            assert_eq!(u_resps[i].code, init_resps[i].code);
            assert_eq!(u_resps[i].count, init_resps[i].count);
        }

        let mut uninit_resps_off = [const { MaybeUninit::<ResponseN<16>>::uninit() }; 6];
        let mut roffsets = [0usize; 6];
        let (u_resps2, u_rc2) = parse_responses_batch_uninit_with_offsets(resp_batch, &mut uninit_resps_off, &mut roffsets).unwrap();
        assert_eq!((u_resps2.len(), u_rc2), (rn, rc));
        assert_eq!(roffsets[0], 0);
        assert_eq!(roffsets[1], 19);

        // 4. Secure responses batch
        let mut init_sresps: [ResponseN<16>; 6] = core::array::from_fn(|_| ResponseN::default());
        let mut sr_out1: [Option<SecureResponseOutcome>; 6] = [None; 6];
        let (srn, src) = parse_responses_secure_batch(resp_batch, &mut init_sresps, &mut sr_out1, &cfg).unwrap();
        assert_eq!(srn, 4);

        let mut uninit_sresps = [const { MaybeUninit::<ResponseN<16>>::uninit() }; 6];
        let mut sr_out2: [Option<SecureResponseOutcome>; 6] = [None; 6];
        let (u_sresps, u_src) = parse_responses_secure_batch_uninit(resp_batch, &mut uninit_sresps, &mut sr_out2, &cfg).unwrap();
        assert_eq!((u_sresps.len(), u_src), (srn, src));
        assert_eq!(sr_out2[..4], sr_out1[..4]);

        let mut uninit_sresps_off = [const { MaybeUninit::<ResponseN<16>>::uninit() }; 6];
        let mut sr_out3: [Option<SecureResponseOutcome>; 6] = [None; 6];
        let mut sroffsets = [0usize; 6];
        let (u_sresps2, u_src2) = parse_responses_secure_batch_uninit_with_offsets(resp_batch, &mut uninit_sresps_off, &mut sr_out3, &mut sroffsets, &cfg).unwrap();
        assert_eq!((u_sresps2.len(), u_src2), (srn, src));
        assert_eq!(sroffsets[..4], roffsets[..4]);

        (init_n, init_consumed, rn, rc)
    });
}

#[test]
fn secure_bailouts_short_responses_pct_targets_long_reasons_and_sec_mask_continuation() {
    let cfg = SecureConfig::default();

    with_all_tiers("secure_bailouts_and_continuation", || {
        // 1. Short responses (< 32 bytes)
        for (raw, code, reason, hdrs) in [
            (&b"HTTP/1.1 200 OK\r\n\r\n"[..], 200u16, &b"OK"[..], 0usize),
            (&b"HTTP/1.1 204 No Content\r\n\r\n"[..], 204, &b"No Content"[..], 0),
            (&b"HTTP/1.1 200 \r\n\r\n"[..], 200, &b""[..], 0),
            (&b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\n"[..], 200, &b"OK"[..], 1),
        ] {
            let mut resp = ResponseN::<8>::default();
            let SecureResponseStatus::Complete(out) = parse_response_secure(raw, &mut resp, &cfg).unwrap() else {
                panic!("expected complete response");
            };
            assert_eq!((out.consumed, resp.code, resp.reason.as_slice(raw), resp.count), (raw.len(), code, reason, hdrs));
        }

        // 2. Long reason phrases (>= 16 bytes)
        let long_reason = b"HTTP/1.1 500 Internal Server Error Occurred Here\r\nContent-Length: 5\r\nX-A: b\r\n\r\n";
        let mut resp = ResponseN::<8>::default();
        let SecureResponseStatus::Complete(out) = parse_response_secure(long_reason, &mut resp, &cfg).unwrap() else {
            panic!("expected complete long reason response");
        };
        assert_eq!((out.consumed, resp.code, resp.reason.as_slice(long_reason), resp.count), (long_reason.len(), 500, &b"Internal Server Error Occurred Here"[..], 2));

        // 3. %-encoded request targets (including across 32B boundary + invalid %)
        let pct_ok = b"GET /api/v1/items/hello%20world/details?q=%2Ffoo%2Fbar&x=1%2B2 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut req = RequestN::<8>::default();
        let SecureStatus::Complete(out) = parse_request_secure(pct_ok, &mut req, &cfg).unwrap() else {
            panic!("expected complete pct request");
        };
        assert_eq!((out.consumed, req.count), (pct_ok.len(), 1));

        let pct_bad = b"GET /api/v1/items/hello%2Gworld/details?q=1234567890 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut req_bad = RequestN::<8>::default();
        assert!(matches!(parse_request_secure(pct_bad, &mut req_bad, &cfg), Err(marbhttp_header::span::SecureError::MalformedRequestTarget)));

        let pct_trunc = b"GET /api/v1/items/hello_world_1234567890%2 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut req_trunc = RequestN::<8>::default();
        assert!(matches!(parse_request_secure(pct_trunc, &mut req_trunc, &cfg), Err(marbhttp_header::span::SecureError::MalformedRequestTarget)));

        // 4. Empty header values, no space after colon, and extra OWS
        let edge_hdrs = b"GET /test HTTP/1.1\r\nHost:example.com\r\nX-Empty:\r\nX-Space: \r\nX-Pad:   val   \r\n\r\n";
        let mut req_edge = RequestN::<8>::default();
        let SecureStatus::Complete(out) = parse_request_secure(edge_hdrs, &mut req_edge, &cfg).unwrap() else {
            panic!("expected complete edge headers request");
        };
        assert_eq!((out.consumed, req_edge.count), (edge_hdrs.len(), 4));
        assert_eq!(req_edge.headers[0].value.as_slice(edge_hdrs), b"example.com");
        assert_eq!(req_edge.headers[1].value.as_slice(edge_hdrs), b"");
        assert_eq!(req_edge.headers[2].value.as_slice(edge_hdrs), b"");
        assert_eq!(req_edge.headers[3].value.as_slice(edge_hdrs), b"val");

        // 5. sec_mask preservation across CTL->SSE4.2 continuation:
        // Header 0 is Host, Header 1 triggers CTL bailout (name len > 31), Header 2 & 3 have conflicting Content-Length!
        let smuggle = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nX-Very-Long-Header-Name-Over-32-Bytes: ok\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n";
        let mut req_smug = RequestN::<8>::default();
        assert!(matches!(parse_request_secure(smuggle, &mut req_smug, &cfg), Err(marbhttp_header::span::SecureError::DuplicateContentLength)));
        true
    });
}

#[test]
fn uri_and_range_thresholds_and_63_64_boundaries_across_all_tiers() {
    with_all_tiers("uri_and_range_boundaries", || {
        // Origin URIs spanning 15..=65 bytes (crossing 16, 32, 64 thresholds)
        for len in [15usize, 16, 17, 30, 31, 32, 33, 45, 63, 64, 65] {
            let mut s = vec![b'a'; len];
            s[0] = b'/';
            s[len / 2] = b'?';
            let t = parse_target_bytes(&s).unwrap();
            assert_eq!(t.form, TargetForm::Origin);
            let pq = t.path_and_query.unwrap();
            assert_eq!(pq.path.len as usize, len / 2);
            assert_eq!(pq.query.unwrap().len as usize, len - len / 2 - 1);
        }

        // Absolute HTTP URIs spanning 16..=80 bytes (regname, IPv4, IPv6)
        for uri in [
            &b"http://a.io/x"[..],
            &b"http://example.com/a"[..],
            &b"https://api.example.com:8443/v1/items?id=42"[..],
            &b"http://192.168.1.10:8080/health?ok=1"[..],
            &b"http://[2001:db8::1]:8080/v1/resource?k=v"[..],
            &b"https://sub.domain.example.org/very/long/path/segment/here?alpha=1&beta=2"[..],
        ] {
            let t = parse_target_bytes(uri).unwrap();
            assert_eq!(t.form, TargetForm::Absolute);
        }

        // Byte ranges crossing 16, 32, 38, 63, 64 byte payload boundaries
        let r63 = b"bytes=0-1,2-3,4-5,6-7,8-9,10-11,12-13,14-15,16-17,18-19,20-21,22-23";
        let r64 = b"bytes=0-1,2-3,4-5,6-7,8-9,10-11,12-13,14-15,16-17,18-19,20-21,22-234";
        let r70 = b"bytes=0-100,200-300,400-500,600-700,800-900,1000-1100,1200-1300,-500";
        for (raw, expected_n) in [(&b"bytes=0-1023"[..], 1usize), (&b"bytes=0-1023, 2048-4095, -512"[..], 3), (&r63[..], 12), (&r64[..], 12), (&r70[..], 8)] {
            let mut out = [ByteRangeSpec::From(0); 16];
            let n = parse_byte_ranges_into(raw, &mut out).unwrap();
            assert_eq!(n, expected_n);
        }
        true
    });
}

#[test]
fn uninit_batch_error_propagation() {
    let bad = b"GET / HTTP/1.1\r\nHost: ok\r\n\r\nBAD\x00LINE\r\n\r\n";
    let mut uninit = [const { MaybeUninit::<RequestN<8>>::uninit() }; 4];
    let err = parse_requests_batch_uninit(bad, &mut uninit).unwrap_err();
    assert_eq!(err, Error::Invalid);
}
