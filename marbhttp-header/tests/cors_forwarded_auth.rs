use marbhttp_header::{
    auth::{parse_authorization, parse_challenges, AuthScheme, Credentials},
    classify_known_header,
    cors::{parse_allow_origin, parse_origin, parse_request_method, AccessControlAllowOrigin, CorsMethod, Origin},
    forwarded::{parse_forwarded, resolve_x_forwarded_for_client, NodeId},
    is_connection_option, is_protected_forwarding_header, KnownHeader, Method,
};
use marbhttp_header_secure::RequestMethod;

#[test]
fn reexports_method_conversions_and_protected_forwarding() {
    // Re-export smoke tests
    assert_eq!(parse_origin(b"null").unwrap(), Origin::Null);
    assert_eq!(parse_allow_origin(b"*").unwrap(), AccessControlAllowOrigin::Any);
    let el = parse_forwarded(b"for=192.0.2.1;proto=https").next().unwrap().unwrap();
    assert_eq!(el.for_node.unwrap().id, NodeId::Ipv4(b"192.0.2.1"));
    assert_eq!(resolve_x_forwarded_for_client(b"192.0.2.1, 198.51.100.1", 1).unwrap(), Some(b"192.0.2.1".as_slice()));
    assert!(matches!(parse_authorization(b"Bearer tok123").unwrap(), Credentials::Bearer(b"tok123")));
    assert_eq!(parse_challenges(b"Basic realm=\"r\"").next().unwrap().unwrap().scheme, AuthScheme::Basic);
    assert_eq!(classify_known_header(b"X-Forwarded-Host"), Some(KnownHeader::XForwardedHost));

    // From<Method> for RequestMethod
    assert_eq!(RequestMethod::from(Method::Head), RequestMethod::Head);
    assert_eq!(RequestMethod::from(Method::Connect), RequestMethod::Connect);
    for m in [Method::Get, Method::Post, Method::Put, Method::Delete, Method::Options, Method::Trace, Method::Patch] {
        assert_eq!(RequestMethod::from(m), RequestMethod::Other);
    }

    // Method <-> CorsMethod interop
    for m in [Method::Get, Method::Head, Method::Post, Method::Put, Method::Delete, Method::Connect, Method::Options, Method::Trace, Method::Patch] {
        let cm = CorsMethod::from(m);
        assert_eq!(parse_request_method(m.as_bytes()).unwrap(), cm);
        assert_eq!(Method::try_from(cm).unwrap(), m);
    }
    assert!(Method::try_from(CorsMethod::Other(b"PROPFIND")).is_err());

    // is_protected_forwarding_header
    for h in [b"Forwarded".as_slice(), b"forwarded", b"X-Forwarded-For", b"x-forwarded-for", b"X-Forwarded-Host", b"X-FORWARDED-HOST", b"X-Forwarded-Proto", b"x-forwarded-proto"] {
        assert!(is_protected_forwarding_header(h), "expected protected: {:?}", core::str::from_utf8(h));
    }
    for h in [b"".as_slice(), b"Host", b"Via", b"X-Forwarded-By", b"Connection", b"X-Custom"] {
        assert!(!is_protected_forwarding_header(h), "unexpected protected: {:?}", core::str::from_utf8(h));
    }
    assert!(is_connection_option(b"keep-alive, x-forwarded-for", b"X-Forwarded-For"));
    assert!(is_protected_forwarding_header(b"X-Forwarded-For"));
}
