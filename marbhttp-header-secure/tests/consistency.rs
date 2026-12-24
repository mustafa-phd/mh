use core::error::Error as CoreError;
use marbhttp_header_secure::{
    auth::{parse_challenges, AuthError, AuthScheme},
    binary_http::{BinaryHttpError, BodyTrackerError},
    cors::{encode_header_names, parse_allow_headers, parse_expose_headers, parse_request_headers, CorsError, CorsHeaderList},
    forwarded::{append_forwarded, append_via, append_x_forwarded_for, ForwardedElement, Node, NodeId, ViaHop},
    huffman::HuffmanError,
    SecureError, SliceSink,
};

#[test]
fn forwarded_appenders_accept_htab_and_reject_ctls_and_obs_text() {
    let mut hop = ForwardedElement::empty();
    hop.for_node = Some(Node { id: NodeId::Ipv4(b"10.0.0.1"), port: None });
    let via_hop = ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"edge1", comment: None };
    let mut buf = [0u8; 256];

    // Valid existing values containing HTAB (0x09) as OWS or inside quoted-string / comment must succeed.
    let mut sink = SliceSink::new(&mut buf);
    append_forwarded(Some(b"for=192.0.2.1;\tproto=https,\tfor=198.51.100.1;ext=\"a\tb\""), &hop, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"for=192.0.2.1;\tproto=https,\tfor=198.51.100.1;ext=\"a\tb\", for=10.0.0.1");

    sink.clear();
    append_x_forwarded_for(Some(b"192.0.2.1,\t198.51.100.1"), b"10.0.0.1", &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"192.0.2.1,\t198.51.100.1, 10.0.0.1");

    sink.clear();
    append_via(Some(b"1.1\tproxy1,\t1.1\tproxy2 (a\tb)"), &via_hop, &mut sink).unwrap();
    assert_eq!(sink.as_slice(), b"1.1\tproxy1,\t1.1\tproxy2 (a\tb), HTTP/2 edge1");

    // CTLs, CRLF, NUL, DEL, and obs-text (>= 0x80) must be rejected without mutating sink.
    for bad in [b"for=192.0.2.1\r\n".as_slice(), b"for=192.0.2.1;ext=\"a\x00b\"", b"for=192.0.2.1;ext=\"a\x7fb\"", b"for=192.0.2.1;ext=\"a\x80b\"", b"for=192.0.2.1;ext=\"a\xffb\""] {
        let mut s = SliceSink::new(&mut buf);
        assert!(append_forwarded(Some(bad), &hop, &mut s).is_err(), "expected error for {bad:?}");
        assert!(s.as_slice().is_empty());
    }
    for bad in [b"192.0.2.1\r\n".as_slice(), b"192.0.2.1\x00", b"192.0.2.1\x7f", b"192.0.2.1\x80"] {
        let mut s = SliceSink::new(&mut buf);
        assert!(append_x_forwarded_for(Some(bad), b"10.0.0.1", &mut s).is_err(), "expected error for {bad:?}");
        assert!(s.as_slice().is_empty());
    }
    for bad in [b"1.1 proxy1\r\n".as_slice(), b"1.1 proxy1 (a\x00b)", b"1.1 proxy1 (a\x7fb)", b"1.1 proxy1 (a\x80b)", b"1.1 proxy1 (a\xffb)"] {
        let mut s = SliceSink::new(&mut buf);
        assert!(append_via(Some(bad), &via_hop, &mut s).is_err(), "expected error for {bad:?}");
        assert!(s.as_slice().is_empty());
    }
}

#[test]
fn challenge_iter_comma_only_and_empty_yield_empty_error() {
    for raw in [b"".as_slice(), b" ", b"\t ", b",", b",,", b", ,", b" , \t , "] {
        let mut it = parse_challenges(raw);
        assert_eq!(it.next(), Some(Err(AuthError::Empty)), "raw={raw:?}");
        assert_eq!(it.next(), None, "iterator must be fused after Empty error for {raw:?}");
    }

    // Leading/trailing commas around valid challenges still parse cleanly.
    let mut it = parse_challenges(b", , Basic realm=\"api\", , ");
    let c = it.next().unwrap().unwrap();
    assert_eq!(c.scheme, AuthScheme::Basic);
    assert_eq!(it.next(), None);

    // Control byte still takes precedence over comma-only Empty.
    let mut ctl = parse_challenges(b",\r\n");
    assert_eq!(ctl.next(), Some(Err(AuthError::InvalidControlByte)));
    assert_eq!(ctl.next(), None);
}

#[test]
fn binary_http_body_tracker_and_huffman_errors_implement_display_and_error() {
    fn assert_err<E: CoreError>(e: E) -> String {
        let msg = e.to_string();
        assert!(!msg.is_empty());
        msg
    }

    for e in [BinaryHttpError::InvalidPseudoHeader, BinaryHttpError::ForbiddenHeader, BinaryHttpError::InvalidHeaderName, BinaryHttpError::InvalidHeaderValue, BinaryHttpError::BufferTooSmall] {
        assert_err(e);
        assert!(e.source().is_none());
    }
    let wrapped = BinaryHttpError::HeaderSecurity(SecureError::MissingHost);
    assert_eq!(assert_err(wrapped), SecureError::MissingHost.to_string());
    assert!(wrapped.source().is_some());

    for e in [BodyTrackerError::BodyTooLarge, BodyTrackerError::ContentLengthMismatch] {
        assert_err(e);
        assert!(e.source().is_none());
    }

    for e in [HuffmanError::InvalidCode, HuffmanError::OutputTooLarge] {
        assert_err(e);
        assert!(e.source().is_none());
    }
}

#[test]
fn cors_header_list_and_request_headers_reject_wildcard_consistently() {
    assert_eq!(parse_allow_headers(b"*"), Ok(CorsHeaderList::Any));
    assert_eq!(parse_allow_headers(b" \t*\t "), Ok(CorsHeaderList::Any));
    assert_eq!(parse_expose_headers(b"*"), Ok(CorsHeaderList::Any));

    for bad in [b"*, X-Custom".as_slice(), b"X-Custom, *", b"*, *", b"*,", b", *", b"Content-Type, *, X-Trace"] {
        assert_eq!(parse_allow_headers(bad), Err(CorsError::InvalidHeaderName), "allow_headers({bad:?})");
        assert_eq!(parse_expose_headers(bad), Err(CorsError::InvalidHeaderName), "expose_headers({bad:?})");
        assert_eq!(parse_request_headers(bad), Err(CorsError::InvalidHeaderName), "request_headers({bad:?})");
    }
    assert_eq!(parse_request_headers(b"*"), Err(CorsError::InvalidHeaderName));

    let mut buf = [0u8; 64];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(encode_header_names(&[b"*"], &mut sink), Ok(1));
    assert_eq!(sink.as_slice(), b"*");
    sink.clear();
    assert_eq!(encode_header_names(&[b"*", b"X-Custom"], &mut sink), Err(CorsError::InvalidHeaderName));
    assert_eq!(encode_header_names(&[b"X-Custom", b"*"], &mut sink), Err(CorsError::InvalidHeaderName));
}

#[cfg(feature = "alloc")]
#[test]
fn int_set_clear_and_capacity_match_int_map() {
    use marbhttp_header_secure::binary_http::{IntMap, IntSet};

    let mut set = IntSet::with_seed(42);
    let mut map = IntMap::with_seed(42);
    assert_eq!((set.len(), set.capacity(), set.is_empty()), (0, 0, true));
    assert_eq!(set.capacity(), map.capacity());

    // Clearing an empty set is a no-op.
    set.clear();
    assert_eq!((set.len(), set.capacity()), (0, 0));

    for k in [0u64, 1, 7, 1024, u64::MAX] {
        assert!(set.insert(k));
        assert!(map.insert(k, k).is_none());
    }
    let cap_before = set.capacity();
    assert!(cap_before >= 16);
    assert_eq!(cap_before, map.capacity());
    assert_eq!(set.len(), 5);

    set.clear();
    map.clear();
    assert_eq!((set.len(), set.is_empty(), set.capacity()), (0, true, cap_before));
    assert_eq!(set.capacity(), map.capacity());
    for k in [0u64, 1, 7, 1024, u64::MAX] {
        assert!(!set.contains(k));
    }

    // Re-inserting after clear reuses retained capacity cleanly.
    assert!(set.insert(u64::MAX));
    assert!(set.insert(99));
    assert_eq!((set.len(), set.capacity()), (2, cap_before));
    assert!(set.contains(u64::MAX) && set.contains(99));
}
