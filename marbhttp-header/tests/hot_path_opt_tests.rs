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
    let chrome = b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";
    let acc = parse_accept(chrome).unwrap();
    let mut it = acc.iter();
    let first = it.next().unwrap();
    assert_eq!((first.ty, first.subtype, first.q), (b"text".as_slice(), b"html".as_slice(), 1000));
    let mut count = 1usize;
    let mut last = first;
    for r in it {
        last = r;
        count += 1;
    }
    assert_eq!(count, 8);
    assert_eq!((last.ty, last.subtype, last.q), (b"application".as_slice(), b"signed-exchange".as_slice(), 700));
    assert_eq!(last.params().next(), Some((b"v".as_slice(), b"b3".as_slice())));

    // 10 ranges (exercises 8 cached + 2 tail)
    let ten = b"a/1,b/2,c/3,d/4,e/5,f/6,g/7,h/8,i/9;q=0.5,j/10;q=0.4";
    let acc10 = parse_accept(ten).unwrap();
    assert_eq!(acc10.iter().count(), 10);
    let r9 = acc10.iter().nth(9).unwrap();
    assert_eq!((r9.subtype, r9.q), (b"10".as_slice(), 400));

    // Negotiate across <=8, 9..=32, and >32 candidate tiers
    let offered_small: &[&[u8]] = &[b"application/json", b"image/webp", b"text/plain"];
    assert_eq!(acc.negotiate(offered_small), Some(b"image/webp".as_slice()));
    let om = OfferedMedia::new(offered_small);
    assert_eq!(acc.negotiate_offered(&om), Some(b"image/webp".as_slice()));

    let mut offered_med = [b"application/octet-stream".as_slice(); 13];
    offered_med[12] = b"text/html";
    assert_eq!(acc.negotiate(&offered_med), Some(b"text/html".as_slice()));
    let om_med = OfferedMedia::new(&offered_med);
    assert_eq!(acc.negotiate_offered(&om_med), Some(b"text/html".as_slice()));

    let mut offered_large = [b"application/octet-stream".as_slice(); 36];
    offered_large[35] = b"image/avif";
    assert_eq!(acc.negotiate(&offered_large), Some(b"image/avif".as_slice()));

    assert!(core::mem::size_of::<Accept<'_>>() <= 80);
}

#[test]
fn accept_language_8_range_and_offered_ows() {
    let hdr = b"fr-CH, fr;q=0.9, en;q=0.8, de;q=0.7, es;q=0.6, it;q=0.5, pt;q=0.4, ja;q=0.3, *;q=0.1";
    let al = parse_accept_language(hdr).unwrap();
    assert_eq!(al.iter().count(), 9);
    let first = al.iter().next().unwrap();
    assert_eq!((first.tag, first.q), (b"fr-CH".as_slice(), 1000));
    let last = al.iter().nth(8).unwrap();
    assert_eq!((last.tag, last.q), (b"*".as_slice(), 100));

    let offered: &[&[u8]] = &[b"  de-DE  ", b"\ten-US\t", b"  ja-JP  ", b"  pt-BR  ", b"   \t   es-MX   \t   "];
    let ol = OfferedLanguages::new(offered);
    assert_eq!(ol.len(), 5);
    assert_eq!(al.negotiate_offered(&ol), Some(b"\ten-US\t".as_slice()));
    assert_eq!(al.negotiate(offered), Some(b"\ten-US\t".as_slice()));

    // Long OWS (>15 bytes) fallback path in OfferedLanguages
    let long_ows: &[&[u8]] = &[b"                    en-GB                    ", b"de"];
    let ol_long = OfferedLanguages::new(long_ows);
    assert_eq!(al.negotiate_offered(&ol_long), Some(long_ows[0]));

    assert!(core::mem::size_of::<AcceptLanguage<'_>>() <= 56);
    assert!(core::mem::size_of::<OfferedLanguages<'_>>() <= 640);
}

#[test]
fn accept_encoding_and_media_type_staged_encoders() {
    let ae = parse_accept_encoding(b"gzip;q=1, br;q=0.9, zstd;q=0.75, deflate;q=0.125, identity;q=0, *;q=0.5").unwrap();
    let mut out = [0u8; 128];
    let n = ae.encode(&mut SliceSink::new(&mut out)).unwrap();
    assert_eq!(&out[..n], b"gzip, br;q=0.9, zstd;q=0.75, deflate;q=0.125, identity;q=0, *;q=0.5");
    // Overflow returns Err and does not partially write
    let mut small = [0u8; 8];
    assert_eq!(ae.encode(&mut SliceSink::new(&mut small)), Err(SinkOverflow));

    // Empty AcceptEncoding
    let empty_ae = AcceptEncoding::default();
    assert_eq!(empty_ae.encode(&mut SliceSink::new(&mut out)).unwrap(), 0);

    // MediaType trailing semicolons (parse_media_inner fast path)
    let mt_semi = parse_media_type(b"text/plain; ; ; ").unwrap();
    assert_eq!(mt_semi.params().count(), 0);
    let mn = mt_semi.format_into(&mut out).unwrap();
    assert_eq!(&out[..mn], b"text/plain");

    // MediaType non-canonical > 256 bytes fallback
    #[cfg(feature = "alloc")]
    {
        let long_val = "a;b".repeat(100);
        let raw = format!("multipart/form-data;  boundary=\"{long_val}\";  charset=\"utf-8\"");
        let mt = parse_media_type(raw.as_bytes()).unwrap();
        let mut vec_out = Vec::new();
        let wn = mt.encode(&mut vec_out).unwrap();
        assert_eq!(wn, vec_out.len());
        assert_eq!(vec_out, format!("multipart/form-data; boundary=\"{long_val}\"; charset=utf-8").as_bytes());
        assert_eq!(mt.to_string().as_bytes(), vec_out.as_slice());
        assert!(format!("{:?}", parse_accept(b"text/html, */*;q=0.5").unwrap()).contains("Accept"));
        assert!(format!("{:?}", parse_accept_language(b"en-US, en;q=0.9").unwrap()).contains("AcceptLanguage"));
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
    cc.max_stale = Some(u32::MAX);
    cc.max_age = Some(u32::MAX);
    cc.s_maxage = Some(u32::MAX);
    cc.min_fresh = Some(u32::MAX);
    cc.stale_while_revalidate = Some(u32::MAX);
    cc.stale_if_error = Some(u32::MAX);
    let expected = b"public, private, no-cache, no-store, no-transform, only-if-cached, must-revalidate, proxy-revalidate, immutable, must-understand, max-stale=4294967295, max-age=4294967295, s-maxage=4294967295, min-fresh=4294967295, stale-while-revalidate=4294967295, stale-if-error=4294967295";
    let mut buf = [0u8; 320];
    let n = cc.format_into(&mut buf).unwrap();
    assert_eq!(&buf[..n], expected.as_slice());
    let mut ebuf = [0u8; 320];
    let en = cc.encode(&mut SliceSink::new(&mut ebuf)).unwrap();
    assert_eq!(&ebuf[..en], expected.as_slice());
    assert!(cc.format_into(&mut buf[..10]).is_none());

    // Bare max-stale
    let bare = CacheControl::default().with_has_max_stale(true);
    let bn = bare.format_into(&mut buf).unwrap();
    assert_eq!(&buf[..bn], b"max-stale");

    // Vary non-canonical staging
    let vary = Vary::parse(b"Accept-Encoding,  Origin ,User-Agent").unwrap();
    let vn = vary.encode(&mut SliceSink::new(&mut buf)).unwrap();
    assert_eq!(&buf[..vn], b"Accept-Encoding, Origin, User-Agent");

    #[cfg(feature = "alloc")]
    {
        assert_eq!(cc.to_string().as_bytes(), expected.as_slice());
        let long_ce = vec!["gzip"; 70].join(",");
        let ce = parse_content_encoding(long_ce.as_bytes()).unwrap();
        let mut cbuf = Vec::new();
        ce.encode(&mut cbuf).unwrap();
        assert_eq!(cbuf, vec!["gzip"; 70].join(", ").as_bytes());
    }
    #[cfg(not(feature = "alloc"))]
    {
        let ce = parse_content_encoding(b"gzip,  br").unwrap();
        let cn = ce.encode(&mut SliceSink::new(&mut buf)).unwrap();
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

    // Oversized (> 512 bytes) falls back to write_atomic
    let big_val = [b'x'; 600];
    let big_sc = SetCookie::new(b"big", &big_val).with_secure(true).with_same_site(SameSite::Strict);
    let mut big_buf = [0u8; 700];
    let bn = big_sc.write_to(&mut SliceSink::new(&mut big_buf)).unwrap();
    assert!(big_buf[..bn].starts_with(b"big=xxx"));
    assert!(big_buf[..bn].ends_with(b"; Secure; SameSite=Strict"));
    // Overflow on oversized cookie leaves sink untouched
    let mut tiny = [0u8; 64];
    let mut tiny_sink = SliceSink::new(&mut tiny);
    assert_eq!(big_sc.write_to(&mut tiny_sink), Err(CookieError::Overflow));
    assert_eq!(tiny_sink.len(), 0);

    #[cfg(feature = "alloc")]
    {
        let mut vbuf = Vec::new();
        let n2 = sc.write_to(&mut vbuf).unwrap();
        assert_eq!(n1, n2);
        assert_eq!(&sbuf[..n1], vbuf.as_slice());
    }
}

#[test]
fn uri_port_split_abs_target_and_etag_trim() {
    assert_eq!(_split_digit_end_port(b"a:8"), Some((b"a".as_slice(), Some(8))));
    assert_eq!(_split_digit_end_port(b"a:80"), Some((b"a".as_slice(), Some(80))));
    assert_eq!(_split_digit_end_port(b"a:443"), Some((b"a".as_slice(), Some(443))));
    assert_eq!(_split_digit_end_port(b"example.com:8080"), Some((b"example.com".as_slice(), Some(8080))));
    assert_eq!(_split_digit_end_port(b"example.com:65535"), Some((b"example.com".as_slice(), Some(65535))));
    assert_eq!(_split_digit_end_port(b"example.com:65536"), None);
    assert_eq!(_split_digit_end_port(b":8080"), None);
    assert_eq!(_split_digit_end_port(b":80"), None);
    assert_eq!(_split_digit_end_port(b"192.168.1.1"), Some((b"192.168.1.1".as_slice(), None)));
    assert_eq!(_split_digit_end_port(b"foo:a123"), Some((b"foo:a123".as_slice(), None)));

    let auth = parse_authority_bytes(b"api.example.com:8443").unwrap();
    assert_eq!((auth.port, auth.kind), (Some(8443), HostKind::RegName));
    let t = parse_target_bytes(b"https://api.example.com:8443/v1/items/1234567890/details?limit=50&offset=100").unwrap();
    assert_eq!(t.form, TargetForm::Absolute);
    assert_eq!(t.authority.unwrap().port, Some(8443));
    assert!(t.path_and_query.unwrap().query.is_some());

    // ETag trim_ows scalar guard edge cases
    assert_eq!(parse_etag(b"\"abc\"").unwrap().tag, b"abc");
    assert_eq!(parse_etag(b" \tW/\"abc\"\t ").unwrap().tag, b"abc");

    // KnownHeader classifier exhaustive check
    for kh in KnownHeader::ALL {
        assert_eq!(classify_known_header(kh.as_bytes()), Some(kh));
        let mut upper = [0u8; 40];
        let b = kh.as_bytes();
        for (i, &c) in b.iter().enumerate() {
            upper[i] = c.to_ascii_uppercase();
        }
        assert_eq!(classify_known_header(&upper[..b.len()]), Some(kh));
    }
    assert_eq!(classify_known_header(b""), None);
    assert_eq!(classify_known_header(b"x"), None);
    assert_eq!(classify_known_header(b"X-Custom-Unknown-Header-Name-12345"), None);
}
