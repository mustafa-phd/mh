use core::error::Error as CoreError;
use marbhttp_header_secure::{
    auth::{parse_challenges, AuthError, AuthScheme},
    binary_http::{BinaryHttpError, BodyTrackerError},
    compact_items,
    cors::{encode_header_names, parse_allow_headers, parse_expose_headers, parse_request_headers, CorsError, CorsHeaderList},
    forwarded::{append_forwarded, append_via, append_x_forwarded_for, ForwardedElement, Node, NodeId, ViaHop},
    huffman::HuffmanError,
    SecureError, SliceSink,
};

compact_items! {
    #[test]
    fn forwarded_appenders_accept_htab_and_reject_ctls_and_obs_text() {
        let mut hop = ForwardedElement::empty(); hop.for_node = Some(Node { id: NodeId::Ipv4(b"10.0.0.1"), port: None });
        let via_hop = ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"edge1", comment: None };
        let mut buf = [0u8; 256]; let mut sink = SliceSink::new(&mut buf);
        append_forwarded(Some(b"for=192.0.2.1;\tproto=https,\tfor=198.51.100.1;ext=\"a\tb\""), &hop, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"for=192.0.2.1;\tproto=https,\tfor=198.51.100.1;ext=\"a\tb\", for=10.0.0.1");
        sink.clear(); append_x_forwarded_for(Some(b"192.0.2.1,\t198.51.100.1"), b"10.0.0.1", &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"192.0.2.1,\t198.51.100.1, 10.0.0.1");
        sink.clear(); append_via(Some(b"1.1\tproxy1,\t1.1\tproxy2 (a\tb)"), &via_hop, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"1.1\tproxy1,\t1.1\tproxy2 (a\tb), HTTP/2 edge1");
        for bad in [b"for=192.0.2.1\r\n".as_slice(), b"for=192.0.2.1;ext=\"a\x00b\"", b"for=192.0.2.1;ext=\"a\x7fb\"", b"for=192.0.2.1;ext=\"a\x80b\"", b"for=192.0.2.1;ext=\"a\xffb\""] {
            let mut s = SliceSink::new(&mut buf); assert!(append_forwarded(Some(bad), &hop, &mut s).is_err() && s.as_slice().is_empty());
        }
        for bad in [b"192.0.2.1\r\n".as_slice(), b"192.0.2.1\x00", b"192.0.2.1\x7f", b"192.0.2.1\x80"] {
            let mut s = SliceSink::new(&mut buf); assert!(append_x_forwarded_for(Some(bad), b"10.0.0.1", &mut s).is_err() && s.as_slice().is_empty());
        }
        for bad in [b"1.1 proxy1\r\n".as_slice(), b"1.1 proxy1 (a\x00b)", b"1.1 proxy1 (a\x7fb)", b"1.1 proxy1 (a\x80b)", b"1.1 proxy1 (a\xffb)"] {
            let mut s = SliceSink::new(&mut buf); assert!(append_via(Some(bad), &via_hop, &mut s).is_err() && s.as_slice().is_empty());
        }
    }

    #[test]
    fn challenge_iter_comma_only_and_empty_yield_empty_error() {
        for raw in [b"".as_slice(), b" ", b"\t ", b",", b",,", b", ,", b" , \t , "] {
            let mut it = parse_challenges(raw); assert_eq!((it.next(), it.next()), (Some(Err(AuthError::Empty)), None));
        }
        let mut it = parse_challenges(b", , Basic realm=\"api\", , ");
        assert_eq!((it.next().unwrap().unwrap().scheme, it.next()), (AuthScheme::Basic, None));
        let mut ctl = parse_challenges(b",\r\n");
        assert_eq!((ctl.next(), ctl.next()), (Some(Err(AuthError::InvalidControlByte)), None));
    }

    #[test]
    fn binary_http_body_tracker_and_huffman_errors_implement_display_and_error() {
        fn assert_err<E: CoreError>(e: E) -> String { let msg = e.to_string(); assert!(!msg.is_empty()); msg }
        for e in [BinaryHttpError::InvalidPseudoHeader, BinaryHttpError::ForbiddenHeader, BinaryHttpError::InvalidHeaderName, BinaryHttpError::InvalidHeaderValue, BinaryHttpError::BufferTooSmall] { assert_err(e); assert!(e.source().is_none()); }
        let wrapped = BinaryHttpError::HeaderSecurity(SecureError::MissingHost);
        assert!(assert_err(wrapped) == SecureError::MissingHost.to_string() && wrapped.source().is_some());
        for e in [BodyTrackerError::BodyTooLarge, BodyTrackerError::ContentLengthMismatch] { assert_err(e); assert!(e.source().is_none()); }
        for e in [HuffmanError::InvalidCode, HuffmanError::OutputTooLarge] {
            assert_err(e); assert!(e.source().is_none());
            let tag = match e { HuffmanError::InvalidCode => 1u8, HuffmanError::OutputTooLarge => 2u8, _ => 0u8 };
            assert!(tag == 1 || tag == 2);
        }
    }

    #[test]
    fn cors_header_list_and_request_headers_reject_wildcard_consistently() {
        assert_eq!((parse_allow_headers(b"*"), parse_allow_headers(b" \t*\t "), parse_expose_headers(b"*"), parse_request_headers(b"*")), (Ok(CorsHeaderList::Any), Ok(CorsHeaderList::Any), Ok(CorsHeaderList::Any), Err(CorsError::InvalidHeaderName)));
        for bad in [b"*, X-Custom".as_slice(), b"X-Custom, *", b"*, *", b"*,", b", *", b"Content-Type, *, X-Trace"] {
            assert_eq!((parse_allow_headers(bad), parse_expose_headers(bad), parse_request_headers(bad)), (Err(CorsError::InvalidHeaderName), Err(CorsError::InvalidHeaderName), Err(CorsError::InvalidHeaderName)));
        }
        let mut buf = [0u8; 64]; let mut sink = SliceSink::new(&mut buf);
        assert_eq!((encode_header_names(&[b"*"], &mut sink), sink.as_slice()), (Ok(1), b"*".as_slice()));
        sink.clear();
        assert_eq!((encode_header_names(&[b"*", b"X-Custom"], &mut sink), encode_header_names(&[b"X-Custom", b"*"], &mut sink)), (Err(CorsError::InvalidHeaderName), Err(CorsError::InvalidHeaderName)));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn int_set_clear_and_capacity_match_int_map() {
        use marbhttp_header_secure::binary_http::{IntMap, IntSet};
        let (mut set, mut map) = (IntSet::with_seed(42), IntMap::with_seed(42));
        assert_eq!((set.len(), set.capacity(), set.is_empty(), map.capacity()), (0, 0, true, 0));
        set.clear(); assert_eq!((set.len(), set.capacity()), (0, 0));
        for k in [0u64, 1, 7, 1024, u64::MAX] { assert!(set.insert(k) && map.insert(k, k).is_none()); }
        let cap_before = set.capacity();
        assert!(cap_before >= 16 && cap_before == map.capacity() && set.len() == 5);
        set.clear(); map.clear();
        assert_eq!((set.len(), set.is_empty(), set.capacity(), map.capacity()), (0, true, cap_before, cap_before));
        for k in [0u64, 1, 7, 1024, u64::MAX] { assert!(!set.contains(k)); }
        assert!(set.insert(u64::MAX) && set.insert(99) && set.len() == 2 && set.capacity() == cap_before && set.contains(u64::MAX) && set.contains(99));
    }
}
