use marbhttp_header::{
    cond::HttpDate,
    media::{parse_accept, parse_accept_language},
    range::{ContentRange, ResolvedByteRange},
    span::Span,
};

#[test]
fn wave24a_media_negotiate_large_offered_and_many_params() {
    let accept = parse_accept(b"text/plain;q=0.4, application/json;v=2;charset=utf-8;q=0.9, */*;q=0.1").unwrap();
    let offered: Vec<&[u8]> = (0..20).map(|i| if i == 18 { b"application/json; a=1; b=2; c=3; d=4; e=5; f=6; g=7; h=8; v=2; charset=utf-8".as_slice() } else { b"text/plain".as_slice() }).collect();
    assert_eq!(accept.negotiate(&offered), Some(offered[18]));

    let lang = parse_accept_language(b"fr;q=0.5, de;q=0.6, en-GB;q=0.95, en;q=0.8").unwrap();
    let langs: Vec<&[u8]> = (0..22).map(|i| if i == 20 { b"en-GB".as_slice() } else { b"fr".as_slice() }).collect();
    assert_eq!(lang.negotiate(&langs), Some(b"en-GB".as_slice()));
}

#[test]
fn wave24a_content_range_and_http_date_format_without_lut() {
    let mut buf = [0u8; 64];
    let cr = ContentRange::bytes(ResolvedByteRange { start: 0, end: 12345 }, Some(987654321));
    assert_eq!(cr.format_into(&mut buf), Some("bytes 0-12345/987654321"));
    assert_eq!(ContentRange::unsatisfied(42).format_into(&mut buf), Some("bytes */42"));
    let mut tiny = [0u8; 5];
    assert_eq!(cr.format_into(&mut tiny), None);

    let dt = HttpDate { year: 2025, month: 12, day: 31, hour: 23, minute: 59, second: 58 };
    assert_eq!(dt.format_into(&mut buf), Some("Wed, 31 Dec 2025 23:59:58 GMT"));
}

#[test]
fn wave24a_absolute_target_port_delegation() {
    let raw = b"https://example.com:8443/api/v1?x=1";
    let parsed = marbhttp_header::span::uri::parse_target(raw, Span { off: 0, len: raw.len() as u32 }).unwrap();
    assert_eq!(parsed.authority.unwrap().port, Some(8443));
    let raw2 = b"http://example.com:80/a";
    let parsed2 = marbhttp_header::span::uri::parse_target(raw2, Span { off: 0, len: raw2.len() as u32 }).unwrap();
    assert_eq!(parsed2.authority.unwrap().port, Some(80));
}
