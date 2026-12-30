//! Edge-case tests for header/media/URI/cookie/known-header hot-path optimizations.

use marbhttp_header::{
    cond::{parse_etag, CacheControl, Vary},
    media::{parse_accept, parse_accept_encoding, parse_accept_language, parse_content_encoding, parse_media_type, Accept, AcceptEncoding, AcceptLanguage, OfferedLanguages, OfferedMedia},
    uri::{parse_authority_bytes, parse_target_bytes, HostKind, TargetForm},
    ByteSink, SinkOverflow, TypedHeader,
};
use marbhttp_header_secure::{
    classify_known_header,
    cookie::{CookieError, SameSite, SetCookie},
    uri::_split_digit_end_port,
    KnownHeader, SliceSink,
};

#[test]
fn accept_8_range_cache_and_negotiate_tiers() {
    let acc = parse_accept(b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7").unwrap();
    let (first, last) = (acc.iter().next().unwrap(), acc.iter().last().unwrap());
    assert_eq!(
        (acc.iter().count(), first.ty, first.subtype, first.q, last.ty, last.subtype, last.q, last.params().next()),
        (8, b"text".as_slice(), b"html".as_slice(), 1000, b"application".as_slice(), b"signed-exchange".as_slice(), 700, Some((b"v".as_slice(), b"b3".as_slice())))
    );

    let acc10 = parse_accept(b"a/1,b/2,c/3,d/4,e/5,f/6,g/7,h/8,i/9;q=0.5,j/10;q=0.4").unwrap();
    let r9 = acc10.iter().nth(9).unwrap();
    assert_eq!((acc10.iter().count(), r9.subtype, r9.q), (10, b"10".as_slice(), 400));

    let offered_small: &[&[u8]] = &[b"application/json", b"image/webp", b"text/plain"];
    let mut offered_med = [b"application/octet-stream".as_slice(); 13];
    offered_med[12] = b"text/html";
    let mut offered_large = [b"application/octet-stream".as_slice(); 36];
    offered_large[35] = b"image/avif";
    assert_eq!(
        (acc.negotiate(offered_small), acc.negotiate_offered(&OfferedMedia::new(offered_small)), acc.negotiate(&offered_med), acc.negotiate_offered(&OfferedMedia::new(&offered_med)), acc.negotiate(&offered_large)),
        (Some(b"image/webp".as_slice()), Some(b"image/webp".as_slice()), Some(b"text/html".as_slice()), Some(b"text/html".as_slice()), Some(b"image/avif".as_slice()))
    );
    assert!(core::mem::size_of::<Accept<'_>>() <= 80);
}

#[test]
fn accept_language_8_range_and_offered_ows() {
    let al = parse_accept_language(b"fr-CH, fr;q=0.9, en;q=0.8, de;q=0.7, es;q=0.6, it;q=0.5, pt;q=0.4, ja;q=0.3, *;q=0.1").unwrap();
    let (first, last) = (al.iter().next().unwrap(), al.iter().nth(8).unwrap());
    assert_eq!((al.iter().count(), first.tag, first.q, last.tag, last.q), (9, b"fr-CH".as_slice(), 1000, b"*".as_slice(), 100));

    let offered: &[&[u8]] = &[b"  de-DE  ", b"\ten-US\t", b"  ja-JP  ", b"  pt-BR  ", b"   \t   es-MX   \t   "];
    let ol = OfferedLanguages::new(offered);
    let long_ows: &[&[u8]] = &[b"                    en-GB                    ", b"de"];
    assert_eq!((ol.len(), al.negotiate_offered(&ol), al.negotiate(offered), al.negotiate_offered(&OfferedLanguages::new(long_ows))), (5, Some(b"\ten-US\t".as_slice()), Some(b"\ten-US\t".as_slice()), Some(long_ows[0])));
    assert!(core::mem::size_of::<AcceptLanguage<'_>>() <= 56 && core::mem::size_of::<OfferedLanguages<'_>>() <= 640);
}

#[test]
fn accept_encoding_and_media_type_staged_encoders() {
    let ae = parse_accept_encoding(b"gzip;q=1, br;q=0.9, zstd;q=0.75, deflate;q=0.125, identity;q=0, *;q=0.5").unwrap();
    let mut out = [0u8; 128];
    let n = ae.encode(&mut SliceSink::new(&mut out)).unwrap();
    assert_eq!((&out[..n], ae.encode(&mut SliceSink::new(&mut [0u8; 8]))), (b"gzip, br;q=0.9, zstd;q=0.75, deflate;q=0.125, identity;q=0, *;q=0.5".as_slice(), Err(SinkOverflow)));
    assert_eq!(AcceptEncoding::default().encode(&mut SliceSink::new(&mut out)).unwrap(), 0);

    let mt_semi = parse_media_type(b"text/plain; ; ; ").unwrap();
    let mn = mt_semi.format_into(&mut out).unwrap();
    assert_eq!((mt_semi.params().count(), &out[..mn]), (0, b"text/plain".as_slice()));

    #[cfg(feature = "alloc")]
    {
        let long_val = "a;b".repeat(100);
        let raw = format!("multipart/form-data;  boundary=\"{long_val}\";  charset=\"utf-8\"");
        let mt = parse_media_type(raw.as_bytes()).unwrap();
        let mut vec_out = Vec::new();
        let wn = mt.encode(&mut vec_out).unwrap();
        assert_eq!((wn, vec_out.as_slice(), mt.to_string().as_bytes()), (vec_out.len(), format!("multipart/form-data; boundary=\"{long_val}\"; charset=utf-8").as_bytes(), vec_out.as_slice()));
        assert!(format!("{:?}", parse_accept(b"text/html, */*;q=0.5").unwrap()).contains("Accept") && format!("{:?}", parse_accept_language(b"en-US, en;q=0.9").unwrap()).contains("AcceptLanguage"));
    }
}

#[test]
fn cache_control_canonical_order_and_vary_staging() {
    let mut cc = CacheControl::default()
        .with_must_understand(true)
        .with_immutable(true)
        .with_proxy_revalidate(true)
        .with_must_revalidate(true)
        .with_only_if_cached(true)
        .with_no_transform(true)
        .with_no_store(true)
        .with_no_cache(true)
        .with_private(true)
        .with_public(true)
        .with_has_max_stale(true);
    (cc.max_stale, cc.max_age, cc.s_maxage, cc.min_fresh, cc.stale_while_revalidate, cc.stale_if_error) = (Some(u32::MAX), Some(u32::MAX), Some(u32::MAX), Some(u32::MAX), Some(u32::MAX), Some(u32::MAX));
    let expected = b"public, private, no-cache, no-store, no-transform, only-if-cached, must-revalidate, proxy-revalidate, immutable, must-understand, max-stale=4294967295, max-age=4294967295, s-maxage=4294967295, min-fresh=4294967295, stale-while-revalidate=4294967295, stale-if-error=4294967295";
    let (mut buf, mut ebuf) = ([0u8; 320], [0u8; 320]);
    let (n, en) = (cc.format_into(&mut buf).unwrap(), cc.encode(&mut SliceSink::new(&mut ebuf)).unwrap());
    assert_eq!((&buf[..n], &ebuf[..en]), (expected.as_slice(), expected.as_slice()));
    assert!(cc.format_into(&mut buf[..10]).is_none());

    let bn = CacheControl::default().with_has_max_stale(true).format_into(&mut buf).unwrap();
    let vn = Vary::parse(b"Accept-Encoding,  Origin ,User-Agent").unwrap().encode(&mut SliceSink::new(&mut ebuf)).unwrap();
    assert_eq!((&buf[..bn], &ebuf[..vn]), (b"max-stale".as_slice(), b"Accept-Encoding, Origin, User-Agent".as_slice()));

    #[cfg(feature = "alloc")]
    {
        assert_eq!(cc.to_string().as_bytes(), expected.as_slice());
        let mut cbuf = Vec::new();
        parse_content_encoding(vec!["gzip"; 70].join(",").as_bytes()).unwrap().encode(&mut cbuf).unwrap();
        assert_eq!(cbuf, vec!["gzip"; 70].join(", ").as_bytes());
    }
    #[cfg(not(feature = "alloc"))]
    {
        let cn = parse_content_encoding(b"gzip,  br").unwrap().encode(&mut SliceSink::new(&mut buf)).unwrap();
        assert_eq!(&buf[..cn], b"gzip, br");
    }
}

#[test]
fn set_cookie_staging_and_oversized_fallback() {
    let sc = SetCookie::new(b"__Host-sid", b"abc123")
        .with_expires(b"Wed, 21 Oct 2015 07:28:00 GMT")
        .with_max_age(3600)
        .with_path(b"/")
        .with_secure(true)
        .with_http_only(true)
        .with_same_site(SameSite::Lax)
        .with_partitioned(true);
    let mut sbuf = [0u8; 256];
    let n1 = sc.write_to(&mut SliceSink::new(&mut sbuf)).unwrap();
    assert_eq!(&sbuf[..n1], b"__Host-sid=abc123; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Lax; Partitioned");

    let big_sc = SetCookie::new(b"big", &[b'x'; 600]).with_secure(true).with_same_site(SameSite::Strict);
    let mut big_buf = [0u8; 700];
    let bn = big_sc.write_to(&mut SliceSink::new(&mut big_buf)).unwrap();
    assert!(big_buf[..bn].starts_with(b"big=xxx") && big_buf[..bn].ends_with(b"; Secure; SameSite=Strict"));
    let mut tiny = [0u8; 64];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!((big_sc.write_to(&mut tiny_sink), tiny_sink.len()), (Err(CookieError::Overflow), 0));

    #[cfg(feature = "alloc")]
    {
        let mut vbuf = Vec::new();
        assert_eq!((sc.write_to(&mut vbuf).unwrap(), &sbuf[..n1]), (n1, vbuf.as_slice()));
    }
}

#[test]
fn uri_port_split_abs_target_and_etag_trim() {
    for (inp, exp) in [
        (b"a:8".as_slice(), Some((b"a".as_slice(), Some(8u16)))),
        (b"a:80", Some((b"a", Some(80)))),
        (b"a:443", Some((b"a", Some(443)))),
        (b"example.com:8080", Some((b"example.com", Some(8080)))),
        (b"example.com:65535", Some((b"example.com", Some(65535)))),
        (b"example.com:65536", None),
        (b":8080", None),
        (b":80", None),
        (b"192.168.1.1", Some((b"192.168.1.1", None))),
        (b"foo:a123", Some((b"foo:a123", None))),
    ] {
        assert_eq!(_split_digit_end_port(inp), exp);
    }
    let auth = parse_authority_bytes(b"api.example.com:8443").unwrap();
    let t = parse_target_bytes(b"https://api.example.com:8443/v1/items/1234567890/details?limit=50&offset=100").unwrap();
    assert_eq!((auth.port, auth.kind, t.form, t.authority.unwrap().port, t.path_and_query.unwrap().query.is_some()), (Some(8443), HostKind::RegName, TargetForm::Absolute, Some(8443), true));
    assert_eq!((parse_etag(b"\"abc\"").unwrap().tag, parse_etag(b" \tW/\"abc\"\t ").unwrap().tag), (b"abc".as_slice(), b"abc".as_slice()));

    for kh in KnownHeader::ALL {
        let mut upper = [0u8; 40];
        let b = kh.as_bytes();
        for (i, &c) in b.iter().enumerate() {
            upper[i] = c.to_ascii_uppercase();
        }
        assert_eq!((classify_known_header(b), classify_known_header(&upper[..b.len()])), (Some(kh), Some(kh)));
    }
    for miss in [b"".as_slice(), b"x", b"X-Custom-Unknown-Header-Name-12345"] {
        assert_eq!(classify_known_header(miss), None);
    }
}
