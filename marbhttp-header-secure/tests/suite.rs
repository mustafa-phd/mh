mod common;

use common::{hdr, mk_pairs, sp, with_sink, NoClaimSink};
use marbhttp_header_secure::SecureError::*;
use marbhttp_header_secure::*;
type Res = Result<SecureMetadata, SecureError>;
macro_rules! th { (err $f:expr; $($s:expr => $e:expr),* $(,)?) => { $(for x in pipes($s) { assert_eq!($f(x), Err($e)); })* };
        (ok $f:expr; $($s:expr),* $(,)?) => { $(for x in pipes($s) { assert!($f(x).is_ok()); })* };
        (disp $($v:ident),*) => { $(let s = format!("{}", $v); assert!(!s.is_empty() && s != format!("{:?}", $v) && core::error::Error::source(&$v).is_none());)* };
        (eq $($a:expr => $b:expr;)*) => { $(assert_eq!($a, $b);)* }; (all $($e:expr;)*) => { $(assert!($e);)* };
        (qsig $c:expr; $($raw:expr, $v:expr, $ka:expr, $upg:expr;)*) => { $(let (m, mp, mf) = (req($raw, &$c, $v, false).unwrap(), req($raw, &$c, $v, true).unwrap(), feed($raw, &$c, $v, None).unwrap()); let ro = SecureOutcome::_from_meta($raw.len(), sp(0, 3), sp(4, 1), $v, 0, m); assert_eq!((m, mp, m.should_keep_alive_request($v), m.is_protocol_upgrade(), ro.should_keep_alive(), ro.is_protocol_upgrade()), (mf, mf, $ka, $upg, $ka, $upg)); assert_ne!(SecureStatus::Complete(ro), SecureStatus::Partial);)* };
        (rsig $c:expr; $($raw:expr, $v:expr, $cd:expr, $ka:expr, $nb:expr, $upg:expr;)*) => { $(let (m, mp, mf) = (resp($raw, &$c, $v, Some($cd), false).unwrap(), resp($raw, &$c, $v, Some($cd), true).unwrap(), feed($raw, &$c, $v, Some(Some($cd))).unwrap()); let ro = SecureResponseOutcome::_from_meta($raw.len(), $v, $cd, sp(13, 2), 0, m); assert_eq!((m, mp, m.should_keep_alive_response($v, Some($cd)), ro.should_keep_alive_for_method(RequestMethod::Other), ro.should_keep_alive_without_body(), ro.is_protocol_upgrade()), (mf, mf, $ka, $ka, $nb, $upg)); assert_ne!(SecureResponseStatus::Complete(ro), SecureResponseStatus::Partial);)* };
        (cfg $c:expr => $($m:ident($v:expr)),*) => {{ let mut x = $c; $(x = x.$m($v);)* x }}; }
fn toks(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&b| b == b' ').filter(|x| !x.is_empty())
}
fn pipes(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&b| b == b'|')
}
fn qhdr(h: &[u8]) -> Vec<u8> {
    [b"GET /x HTTP/1.1\r\nHost: a.com\r\n".as_slice(), h, b"\r\n"].concat()
}
type MkReq = (Vec<u8>, Span, Option<Span>, Option<Span>, Option<Span>, Vec<Header>);
fn mk_req(method: &[u8], target: Option<&[u8]>, authority: Option<&[u8]>, host: Option<&[u8]>, regular: &[(&[u8], &[u8])]) -> MkReq {
    let mut buf = Vec::new();
    let mut add = |s: &[u8]| {
        let o = buf.len() as u32;
        buf.extend_from_slice(s);
        sp(o, s.len() as u32)
    };
    let (m, t, a, h) = (add(method), target.map(&mut add), authority.map(&mut add), host.map(&mut add));
    let hs = regular.iter().map(|&(n, v)| Header { name: add(n), value: add(v) }).collect();
    (buf, m, a, t, h, hs)
}
fn vreq(pairs: &[(&[u8], &[u8])], cfg: &SecureConfig) -> Result<binary_http::BinaryRequestHead, binary_http::BinaryHttpError> {
    let (b, h) = mk_pairs(pairs);
    binary_http::validate_request::<false, true>(&h, &b, (0, 0), cfg)
}
fn vresp(pairs: &[(&[u8], &[u8])], cfg: &SecureConfig) -> Result<binary_http::BinaryResponseHead, binary_http::BinaryHttpError> {
    let (b, h) = mk_pairs(pairs);
    binary_http::validate_response::<false>(&h, &b, (0, 0), cfg)
}
fn vtrail(pairs: &[(&[u8], &[u8])], cfg: &SecureConfig) -> Result<(), binary_http::BinaryHttpError> {
    let (b, h) = mk_pairs(pairs);
    binary_http::validate_trailers::<false>(&h, &b, (0, 0), cfg)
}
fn vreq_static(pairs: &[(&[u8], &[u8])], cfg: &SecureConfig) -> Result<binary_http::BinaryRequestHead, binary_http::BinaryHttpError> {
    let (b, h) = mk_pairs(pairs);
    binary_http::validate_request::<true, true>(&h, &b, (u64::MAX, u64::MAX), cfg)
}
fn rline(b: &[u8]) -> (Span, Span) {
    let s1 = b.iter().position(|&x| x == b' ').unwrap();
    let s2 = b[s1 + 1..].iter().position(|&x| x == b' ').unwrap() + s1 + 1;
    (sp(0, s1 as u32), sp((s1 + 1) as u32, (s2 - s1 - 1) as u32))
}
fn split(buf: &[u8], trim: bool) -> Vec<Header> {
    let (mut out, mut pos) = (Vec::new(), 0);
    while pos < buf.len() {
        let lf = buf[pos..].iter().position(|&b| b == b'\n').map_or(buf.len(), |i| pos + i);
        let line = &buf[pos..if lf > pos && buf[lf - 1] == b'\r' { lf - 1 } else { lf }];
        if line.is_empty() {
            break;
        }
        if let Some(c) = (pos > 0).then(|| line.iter().position(|&b| b == b':')).flatten() {
            let (mut vo, mut vl) = (pos + c + 1, line.len() - c - 1);
            if trim {
                let sl = &buf[vo..vo + vl];
                let s = sl.iter().position(|b| !matches!(b, b' ' | b'\t')).unwrap_or(sl.len());
                let e = sl[s..].iter().rposition(|b| !matches!(b, b' ' | b'\t')).map_or(s, |i| s + i + 1);
                (vo, vl) = (vo + s, e - s);
            }
            out.push(hdr(pos as u32, c as u32, vo as u32, vl as u32));
        }
        pos = (lf + 1).min(buf.len());
    }
    out
}
fn req(b: &[u8], c: &SecureConfig, v: u8, pre: bool) -> Res {
    let ((m, p), hs) = (rline(b), split(b, pre));
    if pre {
        validate_preparsed_request_headers(b, &hs, c, Some(p), v, Some(m))
    } else {
        validate_request_headers_strict(b, &hs, c, Some(p), v, Some(m))
    }
}
fn resp(b: &[u8], c: &SecureConfig, v: u8, s: Option<u16>, pre: bool) -> Res {
    let hs = split(b, pre);
    if pre {
        validate_preparsed_response_headers(b, &hs, c, v, s)
    } else {
        validate_response_headers(b, &hs, c, v, s)
    }
}
fn feed(b: &[u8], c: &SecureConfig, v: u8, st: Option<Option<u16>>) -> Res {
    let mut f = if st.is_some() { FramingState::new_response(c) } else { FramingState::new(c) };
    for h in split(b, true) {
        f.header(b, h.name, h.value, v, true);
    }
    match st {
        Some(s) => f.finish(b, None, None, v, s),
        None => {
            let (m, p) = rline(b);
            f.finish(b, Some(m), Some(p), v, None)
        }
    }
}
fn parity(r: &[u8], ver: u8, cf: &SecureConfig) {
    let (hs, mut f, mut o, mut b, m0, p0) = (split(r, true), FramingState::new(cf), FramingState::new(cf), FramingState::new(cf), Some(sp(0, 3)), Some(sp(4, 1)));
    o.record_crlf(true);
    b.record_crlf(true);
    for &h in &hs {
        f.header(r, h.name, h.value, ver, true);
        o.headers_no_underscores(r, &[h], ver);
    }
    b.headers_no_underscores(r, &hs, ver);
    let exp = f.finish(r, m0, p0, ver, None);
    assert_eq!((o.error(), b.error(), o.finish(r, m0, p0, ver, None), b.finish(r, m0, p0, ver, None)), (f.error(), f.error(), exp, exp));
}
#[test]
fn host_target_and_method_matrix() {
    let (c, br, am) = (SecureConfig::default(), SecureConfig::default().with_allow_browser_target(true), SecureConfig::default().with_allow_any_method(true));
    let r1 = |x: &[u8]| req(x, &c, 1, false);
    let ok_h = b"a a.b api.io localhost example.com dead.beef sub-1.Example.COM api-v2.internal.service.example.com 123.example.com example.123.com 3com.example example.3com a1.example a.b-c.d1 a. example.com. example.com.:80 example.com.: a.com: example.com:80 example.com:0 example.com:65535 example.com:8080 a:80 www.kittyhell.com www.kittyhell.com:8080 a2345678901234567 a2345678.b12345678 sub.domain.example.com sub12.domain.example.com:443 0.0.0.0 0.0.0.0:0 1.2.3.4 1.2.3.4:8080 10.0.0.1:00080 127.0.0.1 127.0.0.1: 127.0.0.1:80 127.0.0.1:65535 255.255.255.255:65535 [::] [::1] [::1]: [::1]:443 [::1]:65535 [2001:db8::1] [2001:db8:85a3:0:0:8a2e:370:7334]:8080 [1:2:3:4:5:6:7:8] [1:2:3:4:5:6::7] [fe80::1]:8080 [::ffff:192.0.2.1]:443 foo_bar.example.com foo~bar.example.com foo%20bar.example.com foo%2Fbar.com:8080";
    let bad_h = b". .. .example.com example..com example.com.. .:80 ..:80 example..com:80 : :80 example.com:65536 example.com:99999 example.com:000080 example.com:abc example.com:80a a:b:80 example.com::80 0 01 0177.0.0.1 0177.0.0.1. 0177.0.0.1:80 127.0.0.01 127.00.0.1:80 018.0.0.1 0x7f.0.0.1 0x7f000001 0x7f.1 2130706433 127.1 127.0.1 1.2.3:80 1.2.3.4. 1.2.3.4.: 127.0.0.1. 127.0.0.1.:8090 127.0.0.256 1.2.3.256:80 256.1.1.1 1a.2.3.4 1.2.3.4.5:80 example.123 example.123. example.123:80 foo.999 123.example.456 a.0x7f example.0x10 a2345678.012345678 a23456789012345..a a234567890123456..cdefgh a23456789012345/example 127.0.0.1:65536 127.0.0.1:000080 127.0.0.1:80:90 127.0.0.1..:80 999999999999999999999 1.2.3.99999999999999:80 [::ffff:01.2.3.4] [::ffff:0177.0.0.1] [::ffff:0177.0.0.1]:8080 [::ffff:127.0.0.01] [::ffff:00.0.0.0] [::ffff:1.2.3.99999999999999] [ ] [] [::1 ::1] [::1]x [::1]:65536 [::1]:abc [::1%eth0] [::1%25eth0] [:::1] [::1:] [:1::] [1::2::3] [2001:db8::gggg] [2001:db8::12345] [1:2:3:4:5:6:7] [1:2:3:4:5:6:7::8] [1:2:3:4:5:6:7:8::] [::1:2:3:4:5:6:7:8] [1:2:3:4:5:6:7:8:9] [::ffff:192.0.2.256] [::ffff:192.0.2.1:80] example.com/path example.com?q=1 example.com#frag user@example.com example.com\\foo foo[bar].com foo]bar.com foo%2.com foo%zz.com foo%.com foo%00.com foo%0d.com foo%0a.com foo%1f.com foo%7f.com";
    for h in toks(ok_h) {
        assert!(host_valid(h) && r1(&[b"GET /x HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\n\r\n"].concat()).is_ok());
    }
    for h in toks(bad_h).chain(pipes(b"|exam ple.com|example\x00.com|example\x7f.com|ex\x80ample.com")) {
        assert!(!host_valid(h));
        if value_control_free(h) {
            assert_eq!(r1(&[b"GET /x HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\n\r\n"].concat()), Err(MalformedHost));
        }
    }
    let mk = |n, l| (0..n).map(|_| vec![b'a'; l]).collect::<Vec<_>>().join(&b'.');
    let (h255, h255p) = (mk(4, 63), [mk(3, 63).as_slice(), b".", &[b'b'; 58], b":8080"].concat());
    th!(all host_valid(&[b'a'; 63]); !host_valid(&[b'a'; 64]); host_valid(&h255); !host_valid(&[h255.as_slice(), b"."].concat()); host_valid(&h255p); !host_valid(&[b"z".as_slice(), &h255p].concat()););
    for (s, es, eb) in [
        (b"/caf%C3%A9 /a%20b /%D8%A7 /a:b@c~d /a/b?x=1&y=2 /a?b?c".as_slice(), true, true),
        (b"/search?q=a[0] /a|b /x{y} /a^b /a`b /a\"b /a<b> /a<b /a{b /a\\b http://a.com/s?q=[1] http://a.com/a\\b", false, true),
        (b"/a#b /a\tb //evil.com/x /caf\xc3 /caf\xc3\xa9 /a%zz /a% /a%2 /a%2G http://a.com/a%zz", false, false),
    ] {
        for t in toks(s) {
            let b = [b"GET ".as_slice(), t, b" HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat();
            assert_eq!((r1(&b).is_ok(), req(&b, &br, 1, false).is_ok()), (es, eb));
        }
    }
    for m in toks(b"PROPFIND QUERY FOO") {
        assert!(req(&[m, b" /x HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat(), &am, 1, false).is_ok());
    }
    th!(ok r1; b"OPTIONS * HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://a.com:/x HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET https://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET HTTP://EXAMPLE.COM:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n|DELETE /x HTTP/1.1\r\nHost: a.com\r\n\r\n");
    th!(err r1;
            b"GET http://evil.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET http://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET https://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT internal.corp:443 HTTP/1.1\r\nHost: public.com:443\r\n\r\n" => HostAuthorityMismatch,
            b"GET http://0177.0.0.1/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT 0177.0.0.1:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|CONNECT a.com: HTTP/1.1\r\nHost: a.com:\r\n\r\n|CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT /path HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT http://example.com:443/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n|GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|GET * HTTP/1.1\r\nHost: a.com\r\n\r\n|POST * HTTP/1.1\r\nHost: a.com\r\n\r\n" => MalformedRequestTarget,
            b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n|CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n" => UnexpectedBody,
            b"GET /x HTTP/1.1\r\n\r\n" => MissingHost, b"GET /x HTTP/1.1\r\nHost: \r\n\r\n|GET /x HTTP/1.1\r\nHost:\r\n\r\n" => MalformedHost,
            b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n|get /x HTTP/1.1\r\nHost: a.com\r\n\r\n|PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n" => UnknownMethod);
    let bm = b"GE\x01T /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
    th!(eq req(b"GET /x HTTP/1.0\r\n\r\n", &c, 0, false).is_ok() => true; req(bm, &am, 1, false) => Err(MalformedMethod); r1(bm) => Err(UnknownMethod); validate_method(b"GET BAD;M", sp(0, 3), &c) => Ok(()); validate_method(b"GET BAD;M", sp(4, 5), &am) => Err(MalformedMethod); validate_method(b"GET BAD;M", sp(0, 0), &am) => Err(MalformedMethod); validate_method(b"GET", sp(99, 3), &c) => Err(Parse(ParseError::Invalid)););
}
#[test]
fn name_value_and_injection_matrix() {
    let (c, lus, rel, p0, m0) = (SecureConfig::default(), SecureConfig::default().with_strict_no_underscores(false), SecureConfig::default().with_strict_crlf(false), Some(sp(4, 1)), Some(sp(0, 3)));
    th!(eq req(&qhdr(b"X_Custom_Id: 123\r\n"), &lus, 1, false).is_ok() => true; req(&qhdr(b"X_Custom_Id: 123\r\n"), &c, 1, false) => Err(UnderscoreInHeaderName););
    th!(all toks(b"content-length Content-Length CONTENT-LENGTH").all(_swar::is_content_length_14); pipes(b"content\rlength|content_length|content-lengt|content-lengthx").all(|x| !_swar::is_content_length_14(x)); toks(b"transfer-encoding Transfer-Encoding TRANSFER-ENCODING").all(_swar::is_transfer_encoding_17); pipes(b"transfer\rencoding|transfer_encoding|transfer-encodin|transfer-encodingx").all(|x| !_swar::is_transfer_encoding_17(x)); matches_obfuscated_header(b"Content_Length", OBF_FRAMING); matches_obfuscated_header(b"H_ost", OBF_FRAMING); matches_obfuscated_header(b"_Host_", OBF_FRAMING); !matches_obfuscated_header(b"X_Custom", OBF_FRAMING););
    for n in toks(b"Con_nection _Connection HTTP2_Settings Up_grade Content_Length Transfer_Encoding H_ost Content__Length ContentLength_ Transfer__Encoding") {
        let b = qhdr(&[n, b": val\r\n"].concat());
        assert_eq!((req(&b, &lus, 1, false), feed(&b, &lus, 1, None)), (Err(UnderscoreInHeaderName), Err(UnderscoreInHeaderName)));
    }
    assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"x_custom_id", b"123")], &lus).is_ok());
    assert!(vresp(&[(b":status", b"200"), (b"x_custom_id", b"123")], &lus).is_ok());
    for n in toks(b"content__length contentlength_ transfer__encoding content_length transfer_encoding h_ost") {
        let err = binary_http::BinaryHttpError::HeaderSecurity(UnderscoreInHeaderName);
        assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (n, b"1")], &lus), Err(err));
        assert_eq!(vresp(&[(b":status", b"200"), (n, b"1")], &lus), Err(err));
    }
    for len in [0, 1, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65] {
        for tr in [b"\x00\x7f\x01\r\n\r\n                ".as_slice(), b""] {
            let (rb, qb) = ([b"X-Val: ".as_slice(), &vec![b'a'; len], tr].concat(), [b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Val: ".as_slice(), &vec![b'a'; len], tr].concat());
            let (rhs, qhs) = ([hdr(0, 5, 7, len as u32)], [hdr(16, 4, 22, 5), hdr(29, 5, 36, len as u32)]);
            assert!(validate_response_headers(&rb, &rhs, &rel, 1, Some(200)).is_ok() && validate_request_headers_strict(&qb, &qhs, &rel, p0, 1, m0).is_ok());
            if len > 0 {
                for b in [0u8, 9, 10, 13, 31, 32, 126, 127, 128, 255] {
                    let (exp, mut r2, mut q2) = ((b == 9 || b > 31) && b != 127, rb.clone(), qb.clone());
                    (r2[7 + len - 1], q2[36 + len - 1]) = (b, b);
                    assert_eq!((validate_response_headers(&r2, &rhs, &rel, 1, Some(200)).is_ok(), validate_request_headers_strict(&q2, &qhs, &rel, p0, 1, m0).is_ok()), (exp, exp));
                }
            }
        }
    }
    for inj in pipes(b"a\r\nX-Inj: 1|a\nX-Inj: 1|a\rX-Inj: 1|a\x00b") {
        let (qb, rb) = ([b"GET / HTTP/1.1\r\nHost: a.com\r\nX-V: ".as_slice(), inj, b"\r\n\r\n"].concat(), [b"HTTP/1.1 200 OK\r\nX-V: ".as_slice(), inj, b"\r\n\r\n"].concat());
        let (qhs, rhs) = ([hdr(16, 4, 22, 5), hdr(29, 3, 34, inj.len() as u32)], [hdr(17, 3, 22, inj.len() as u32)]);
        th!(eq validate_request_headers_strict(&qb, &qhs, &c, p0, 1, m0) => Err(MalformedHeaderValue); validate_response_headers(&rb, &rhs, &c, 1, Some(200)) => Err(MalformedHeaderValue); validate_response_headers(&rb, &rhs, &c.with_allow_relaxed_header_values(true), 1, Some(200)) => Err(MalformedHeaderValue););
    }
}
#[test]
fn framing_crlf_limits_signals_and_config() {
    let c = SecureConfig::default();
    let (ate, lcrlf, rr, lim, clim, am) =
        (c.with_allow_te_list(true), c.with_strict_crlf(false), c.with_allow_relaxed_header_values(true), c.with_max_headers(2), c.with_max_name(8).with_max_value(10).with_max_target(6), c.with_allow_any_method(true));
    let (r1, rcl, base, inv, p2, m2) = (|x: &[u8]| req(x, &c, 1, false), |x: &[u8]| req(x, &clim, 1, false), b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", Err(Parse(ParseError::Invalid)), sp(4, 2), sp(0, 3));
    let (qchk, rc) = (
        |h: &[u8]| {
            let r = qhdr(h);
            let a = r1(&r);
            assert_eq!(a, feed(&r, &c, 1, None));
            a
        },
        |b, hs: &[Header], p, m| validate_request_headers_strict(b, hs, &c, Some(p), 1, Some(m)),
    );
    for n in [1, 4, 7, 10, 14, 16, 17, 24, 32, 48] {
        parity(&[b"GET / HTTP/1.1\r\nHost: ex.com\r\n".as_slice(), &vec![b'a'; n], b": v\r\n\r\n"].concat(), 1, &c);
    }
    for r in pipes(b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ChUnKeD\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nConnection: host\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nContent-Length: 00000000000000000005\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n|GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n|GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n") { parity(r, 1, &c); }
    for (r, v, cfg) in [
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n".as_slice(), 1, &ate),
        (b"GET / HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n", 0, &c),
        (b"GET / HTTP/1.1\r\nHost: bad..host\r\nUpgrade: websocket\r\nX-Too-Long-Name: v\r\n\r\n", 1, &c.with_max_name(12)),
    ] {
        parity(r, v, cfg);
    }
    for t in pipes(b"Host: ok.com\r\n|Content-Length: 128\r\n|Content-Length: 1\r\nContent-Length: 2\r\n|Content-Length: 9999999999999999999\r\n|Content-Length: \r\n|Content-Length: abc\r\n|Transfer-Encoding: chunked\r\n|Transfer-Encoding: gzip\r\n|Content-Length: 5\r\nTransfer-Encoding: chunked\r\n|Upgrade: websocket\r\n|Connection: host\r\n|Bad;Name: ok\r\n|X-Ctrl: \x01\r\n|X-Bare: ok\n") { assert_eq!(r1(&[b"GET /x HTTP/1.1\r\nHost: bad..host\r\n".as_slice(), t, b"\r\n"].concat()), Err(MalformedHost)); }
    for (s, so, lo) in [
        (b"chunked|CHUNKED".as_slice(), true, true),
        (b"gzip, chunked|deflate, gzip, chunked|  gzip , \t chunked  |br,chunked", false, true),
        (b"|gzip|chunked, gzip|chunked, chunked|gzip, chunked, chunked|, chunked|gzip, , chunked|gzip, chunked,|gz;ip, chunked|gz ip, chunked", false, false),
    ] {
        for v in pipes(s) {
            let (qb, rb) = ([b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ".as_slice(), v, b"\r\n\r\n"].concat(), [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ".as_slice(), v, b"\r\n\r\n"].concat());
            assert_eq!((te_chunked(v, false), te_chunked(v, true), req(&qb, &ate, 1, false).is_ok(), resp(&rb, &ate, 1, Some(200), false).is_ok()), (so, lo, lo, lo));
        }
    }
    for (b, v) in [
        (b"GET /x HTTP/1.1\nHost: a.com\r\n\r\n".as_slice(), 1u8),
        (b"GET /x HTTP/1.0\n\r\n", 0),
        (b"GET /x HTTP/1.1\r\nHost: a.com\nX: y\r\n\r\n", 1),
        (b"GET /x HTTP/1.1\r\nHost: a.com  \n\r\n", 1),
        (b"GET /x HTTP/1.1\r\nHost: a.com\r\n\n", 1),
        (b"GET /x HTTP/1.0\r\n\n", 0),
    ] {
        assert_eq!((req(b, &c, v, false), req(b, &c, v, true)), (Err(BareLineEnding), Err(BareLineEnding)));
        assert!(req(b, &lcrlf, v, false).is_ok() && req(b, &lcrlf, v, true).is_ok());
    }
    for b in pipes(b"HTTP/1.1 200 OK\nContent-Length: 5\r\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5  \n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\n|HTTP/1.1 204 No Content\n\r\n|HTTP/1.1 204 No Content\n\n|HTTP/1.1 204 No Content\r\n\n") { assert_eq!((resp(b, &c, 1, Some(200), false), resp(b, &c, 1, Some(200), true)), (Err(BareLineEnding), Err(BareLineEnding))); assert!(resp(b, &lcrlf, 1, Some(200), false).is_ok() && resp(b, &lcrlf, 1, Some(200), true).is_ok()); }
    for (s, cl_ok, te_ok) in [(None, true, true), (Some(100), false, false), (Some(101), false, false), (Some(200), true, true), (Some(204), false, false), (Some(304), true, false)] {
        assert_eq!((resp(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", &c, 1, s, false).is_ok(), resp(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", &c, 1, s, false).is_ok()), (cl_ok, te_ok));
    }
    let (pe, msg, w) = (ParseError::Invalid, format!("{}", ParseError::Invalid), Parse(ParseError::Invalid));
    assert!(!msg.is_empty() && msg != format!("{pe:?}") && core::error::Error::source(&pe).is_none());
    assert_eq!((format!("{w}"), format!("{}", core::error::Error::source(&w).unwrap())), (msg.clone(), msg));
    for (raw, exp) in [
        (b"CoNnEcT /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), None),
        (b"CoNnEcT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", Some(MalformedRequestTarget)),
        (b"CONNECT /x HTTP/1.1\r\nHost: a.com\r\n\r\n", Some(MalformedRequestTarget)),
        (b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", Some(UnexpectedBody)),
        (b"CONNEC /x HTTP/1.1\r\nHost: a.com\r\n\r\n", None),
        (b"CONNECTX /x HTTP/1.1\r\nHost: a.com\r\n\r\n", None),
    ] {
        let r = req(raw, &am, 1, false);
        assert_eq!((r, r.err()), (feed(raw, &am, 1, None), exp));
    }
    th!(err qchk; b"Content-Length: 10\r\nContent-Length: 10\r\n|Content-Length: 5\r\nContent-Length: 10\r\n" => DuplicateContentLength, b"Content-Length: \r\n|Content-Length: 12a\r\n|Content-Length: +5\r\n|Content-Length: 5, 5\r\n|Content-Length: -5\r\n|Content-Length: 999999999999999999999999\r\n" => MalformedContentLength, b"Content-Length: 9223372036854775808\r\n|Content-Length: 18446744073709551615\r\n" => ContentLengthTooLarge, b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n" => DuplicateTransferEncoding, b"Transfer-Encoding: chunke\r\n|Transfer-Encoding: chunkedx\r\n" => MalformedTransferEncoding, b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n" => ContentLengthAndTransferEncoding, b"Connection: Content-Length\r\n|Connection: Transfer-Encoding\r\n|Connection: keep-alive, Content-Length\r\n|Connection: Host\r\n|Connection: keep-alive, host\r\n" => ConnectionListsFramingHeader);
    th!(err rcl; b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-1234567:v\r\n\r\n|GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-1:0123456789a\r\n\r\n" => TooLarge, b"GET /123456 HTTP/1.1\r\nHost: a.com\r\n\r\n" => TargetTooLarge);
    let (bm, bp) = rline(base);
    th!(eq resp(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", &c, 1, Some(304), false) => Err(ContentLengthAndTransferEncoding); resp(b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", &c, 1, Some(304), false) => Err(UnexpectedBody); !format!("{:?}", FramingState::new(&c).clone()).is_empty() => true; parse_content_length(b"") => None; parse_content_length(b"0") => Some(0); parse_content_length(b"18446744073709551615") => Some(u64::MAX); parse_content_length(b"18446744073709551616") => None; parse_content_length(b"0000000000000000000042") => Some(42); req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nA: 1\r\nB: 2\r\n\r\n", &lim, 1, false) => Err(TooLarge); rcl(b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-123456:0123456789\r\n\r\n").is_ok() => true; validate_request_headers_strict(base, &[hdr(999, 4, 23, 5)], &c, Some(bp), 1, Some(bm)) => inv; validate_response_headers(base, &[hdr(17, 4, 23, 999)], &c, 1, Some(200)) => inv; rc(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Fold: a\r\n b\r\n\r\n", &[hdr(17, 4, 22, 6), hdr(30, 6, 37, 6)], p2, m2) => Err(MalformedHeaderValue); rc(b"GET /x HTTP/1.1\rHost: a.com\r\n\r\n", &[hdr(16, 4, 21, 6)], p2, m2) => Err(BareLineEnding); rc(b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r", &[hdr(17, 4, 22, 6)], p2, m2) => Err(BareLineEnding); rc(b"\r\nGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &[hdr(19, 4, 24, 6)], sp(6, 2), sp(2, 3)).is_ok() => true; rc(b"\rGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &[hdr(18, 4, 23, 6)], sp(5, 2), sp(1, 3)) => Err(BareLineEnding); validate_response_headers(b"HTTP/1.1 204 No Content\r\r\n", &[], &c, 1, Some(204)) => Err(BareLineEnding); (rr.has_response_leniency(), c.has_response_leniency()) => (true, false); resp(b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x01\x7fb\r\n\r\n", &rr, 1, Some(200), false).is_ok() => true; resp(b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x00b\r\n\r\n", &rr, 1, Some(200), false) => Err(MalformedHeaderValue); resp(b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x01b\r\n\r\n", &c, 1, Some(200), false) => Err(MalformedHeaderValue); (sp(4, 6).is_empty(), sp(4, 6).as_range()) => (false, 4..10); (sp(4, 6).as_slice(base), sp(u32::MAX, 1).get(base)) => (b"/x HTT".as_slice(), None););
    th!(qsig c; b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n", 1, true, false; b"GET / HTTP/1.0\r\n\r\n", 0, false, false; b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", 0, true, false; b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, close\r\n\r\n", 1, false, false; b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n", 1, true, true;);
    th!(rsig c; b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 1, 200, true, true, false; b"HTTP/1.1 200 OK\r\n\r\n", 1, 200, false, true, false; b"HTTP/1.1 204 No Content\r\n\r\n", 1, 204, true, true, false; b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", 1, 304, true, true, false; b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n", 1, 304, false, false, false; b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n", 0, 200, true, true, false; b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n", 1, 101, false, true, true;);
    let cu = th!(cfg c => with_max_head(16_384), with_max_headers(32), with_max_name(128), with_max_value(8_192), with_strict_no_underscores(false), with_allow_te_list(true), with_strict_crlf(false), with_max_leading_empty_lines(3), with_max_content_length(1 << 20), with_allow_any_method(true), with_max_target(4_096), with_allow_browser_target(true), with_allow_spaces_after_header_name_in_responses(true), with_allow_multiple_spaces_in_response_status_delimiters(true), with_allow_relaxed_header_values(true), with_allow_extended_connect(true));
    assert!(cu.has_response_leniency() && cu.allow_extended_connect && cu.max_head == 16_384 && cu.max_target == 4_096);
    th!(disp TooLarge, DuplicateContentLength, DuplicateTransferEncoding, ContentLengthAndTransferEncoding, DuplicateHost, MissingHost, UnknownMethod, MalformedMethod, HostAuthorityMismatch, UnderscoreInHeaderName, MalformedContentLength, ContentLengthTooLarge, MalformedTransferEncoding, MalformedHost, MalformedRequestTarget, MalformedHeaderName, MalformedHeaderValue, BareLineEnding, UnexpectedBody, TooManyLeadingEmptyLines, ConnectionListsFramingHeader, TargetTooLarge);
}
#[test]
fn hardening_robustness_and_simd_parity() {
    let (c, br) = (SecureConfig::default(), SecureConfig::default().with_allow_browser_target(true));
    let (r1, p1) = (|x: &[u8]| req(x, &c, 1, false), |x: &[u8]| req(x, &c, 1, true));
    for len in [0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65] {
        for &ch in &[0x09u8, 0x20, 0x7e, 0x80, 0xc3, 0xff] {
            let mut v = vec![b'a'; len];
            if len > 0 {
                (v[0], v[len / 2], v[len - 1]) = (ch, ch, ch);
            }
            let raw = [b"GET / HTTP/1.1\r\nHost: a.com\r\nX-V: ".as_slice(), &v, b"\r\n\r\n"].concat();
            assert!(value_control_free(&v) && validate_request_headers_strict(&raw, &[hdr(16, 4, 22, 5), hdr(29, 3, 34, len as u32)], &c, Some(sp(4, 1)), 1, Some(sp(0, 3))).is_ok());
        }
        if len > 0 {
            for &bad in &[0x00u8, 0x08, 0x0a, 0x0d, 0x1f, 0x7f] {
                for pos in [0, len / 2, len - 1] {
                    let mut v = vec![b'a'; len];
                    v[pos] = bad;
                    assert!(!value_control_free(&v));
                }
            }
        }
    }
    for off in [0usize, 1, 14, 15, 16, 30, 31, 32, 47, 48, 63, 64] {
        let pre = vec![b'a'; off];
        for tok in [b"%20".as_slice(), b"%C3%A9", b"@user", b"~home", b"$var", b"!bang"] {
            let raw = [b"GET /".as_slice(), &pre, tok, b"/tail0123456789abcdef HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat();
            assert!(r1(&raw).is_ok() && p1(&raw).is_ok() && req(&raw, &br, 1, false).is_ok());
        }
        for bad in [b"%2".as_slice(), b"%zz", b"%2G", b"#frag", b"<tag>"] {
            assert_eq!(r1(&[b"GET /".as_slice(), &pre, bad, b"/tail0123456789abcdef HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat()), Err(MalformedRequestTarget));
        }
    }
    for h in [
        b"my-service.my-namespace.svc.cluster.local.us-east-1.compute.internal".as_slice(),
        b"my-service.my-namespace.svc.cluster.local.us-east-1.compute.internal:8443",
        b"my-service.my-namespace.svc.cluster.local.us-east-1.compute.internal.:443",
        b"api-v2.prod-cluster-01.eu-west-1.internal.service.example-corp.cloud:65535",
        b"a1.b2:80",
    ] {
        assert!(host_valid(h));
    }
    let (l63, l64) = (vec![b'a'; 63], vec![b'a'; 64]);
    assert!(!host_valid(b"127.0.0.1.:8090") && !host_valid(b"127.0.0.1.") && host_valid(&[l63.as_slice(), b".", &l63, b":443"].concat()) && host_valid(&[l63.as_slice(), b".", &l63, b".", &l63].concat()));
    for h in [
        [l64.as_slice(), b".com"].concat(),
        [b"sub.".as_slice(), &l64, b".com"].concat(),
        [b"sub.".as_slice(), &l64, b":443"].concat(),
        [l63.as_slice(), b".", &l64].concat(),
        [l63.as_slice(), b"..com"].concat(),
        [l63.as_slice(), b".123:443"].concat(),
        [l63.as_slice(), b".com:65536"].concat(),
        [l63.as_slice(), b".com:000080"].concat(),
    ] {
        assert!(!host_valid(&h));
    }
    for raw in [b"GET /x HTTP/1.1\r\nHost: a.com  \r\nX-Pad: val\t \r\n\r\n".as_slice(), b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-A: 1\r\nX-B: 2\r\n\r\n"] {
        assert!(p1(raw).is_ok() && r1(raw).is_ok());
    }
    let (base, mut fr, mut fr2, mut fr3, mut fr4) = (b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", FramingState::new(&c), FramingState::new(&c), FramingState::new(&c), FramingState::new(&c));
    let _ = sp(u32::MAX, u32::MAX).as_range();
    fr.header(base, sp(0, 0), sp(0, 1), 1, true);
    fr2.headers_no_underscores(base, &[hdr(0, 0, 0, 1)], 1);
    fr3.header(base, sp(u32::MAX, 4), sp(0, 1), 1, true);
    fr4.headers_no_underscores(base, &[hdr(u32::MAX, 4, 0, 1)], 1);
    th!(eq p1(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Bare: ok\nContent-Length: abc\r\n\r\n") => Err(BareLineEnding);
        p1(b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Bare: ok\nContent-Length: abc\r\n\r\n") => Err(MalformedHost);
        resp(b"HTTP/1.1 200 OK\r\nX-A: 1  \r\nContent-Length: 5 \t\r\n\r\n", &c, 1, Some(200), true).unwrap().content_length => Some(5);
        resp(b"HTTP/1.1 200 OK\r\nX-A: 1\nContent-Length: abc\r\n\r\n", &c, 1, Some(200), true) => Err(BareLineEnding);
        validate_request_headers_strict(base, &[hdr(17, 4, 23, 5)], &c, Some(sp(4, 2)), 2, Some(sp(0, 3))) => Err(Parse(ParseError::Invalid));
        validate_response_headers(b"HTTP/1.1 200 OK\r\n\r\n", &[], &c, 2, Some(200)) => Err(Parse(ParseError::Invalid));
        validate_request_headers_strict(b"GET //evil HTTP/1.1\r\nHost: a.com\r\n\r\n", &[hdr(21, 4, 27, 5)], &c, Some(sp(4, 6)), 1, None) => Err(MalformedRequestTarget);
        validate_request_headers_strict(base, &[], &c, Some(sp(u32::MAX, 1)), 0, None) => Err(Parse(ParseError::Invalid));
        (fr.error(), fr2.error(), fr3.error(), fr4.error(), FramingState::new(&c).finish(base, None, None, 2, None)) => (Some(MalformedHeaderName), Some(MalformedHeaderName), Some(Parse(ParseError::Invalid)), Some(Parse(ParseError::Invalid)), Err(Parse(ParseError::Invalid)));
    );
    let mix = b"GET / HTTP/1.1\r\nDate: Tue, 23 Dec 2026 00:00:00 GMT\r\nETag: \"abc\"\r\nReferer: https://ex.com/\r\nUser-Agent: marb/1.0\r\nSet-Cookie: a=1\r\nSec-Fetch-Dest: document\r\nIf-Modified-Since: Tue, 23 Dec 2026 00:00:00 GMT\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 12\r\n\r\n";
    parity(mix, 1, &c);
    assert_eq!(r1(mix).unwrap().content_length, Some(12));
}
#[test]
fn multiline_transfer_encoding_matrix() {
    let (def, ate) = (SecureConfig::default(), SecureConfig::default().with_allow_te_list(true));
    for hdrs in [
        b"Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n".as_slice(),
        b"Transfer-Encoding: deflate\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: CHUNKED\r\n",
        b"Transfer-Encoding: gzip, deflate\r\nTransfer-Encoding: br, chunked\r\n",
        b"Transfer-Encoding:   gzip \t\r\nTransfer-Encoding: \tchunked  \r\n",
    ] {
        let (qb, rb) = (qhdr(hdrs), [b"HTTP/1.1 200 OK\r\n".as_slice(), hdrs, b"\r\n"].concat());
        assert_eq!((req(&qb, &def, 1, false), resp(&rb, &def, 1, Some(200), false)), (Err(MalformedTransferEncoding), Err(MalformedTransferEncoding)));
        assert!(
            req(&qb, &ate, 1, false).unwrap().is_chunked
                && req(&qb, &ate, 1, true).unwrap().is_chunked
                && resp(&rb, &ate, 1, Some(200), false).unwrap().is_chunked
                && resp(&rb, &ate, 1, Some(200), true).unwrap().is_chunked
        );
        parity(&qb, 1, &ate);
    }
    assert_eq!(
        (req(&qhdr(b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"), &def, 1, false), req(&qhdr(b"Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n"), &def, 1, false)),
        (Err(DuplicateTransferEncoding), Err(DuplicateTransferEncoding))
    );
    for (hdrs, exp) in [
        (b"Transfer-Encoding: gzip\r\nTransfer-Encoding: deflate\r\n".as_slice(), MalformedTransferEncoding),
        (b"Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n", MalformedTransferEncoding),
        (b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", MalformedTransferEncoding),
        (b"Transfer-Encoding: gzip, chunked\r\nTransfer-Encoding: chunked\r\n", MalformedTransferEncoding),
        (b"Transfer-Encoding: \r\nTransfer-Encoding: chunked\r\n", MalformedTransferEncoding),
        (b"Transfer-Encoding: gzip, \r\nTransfer-Encoding: chunked\r\n", MalformedTransferEncoding),
        (b"Transfer-Encoding: gzip\r\nTransfer-Encoding: \r\n", MalformedTransferEncoding),
        (b"Transfer-Encoding: gz;ip\r\nTransfer-Encoding: chunked\r\n", MalformedTransferEncoding),
        (b"Transfer-Encoding: gz ip\r\nTransfer-Encoding: chunked\r\n", MalformedTransferEncoding),
        (b"Transfer-Encoding: gzip\r\nContent-Length: 5\r\n", ContentLengthAndTransferEncoding),
        (b"Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n", ContentLengthAndTransferEncoding),
        (b"Content-Length: 5\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n", ContentLengthAndTransferEncoding),
    ] {
        let (qb, rb) = (qhdr(hdrs), [b"HTTP/1.1 200 OK\r\n".as_slice(), hdrs, b"\r\n"].concat());
        assert_eq!(
            (req(&qb, &ate, 1, false), req(&qb, &ate, 1, true), feed(&qb, &ate, 1, None), resp(&rb, &ate, 1, Some(200), false), resp(&rb, &ate, 1, Some(200), true)),
            (Err(exp), Err(exp), Err(exp), Err(exp), Err(exp))
        );
        parity(&qb, 1, &ate);
    }
    assert_eq!(
        (
            req(b"POST /x HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", &ate, 0, false),
            req(b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", &ate, 1, false),
            resp(b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", &ate, 1, Some(204), false),
            resp(b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", &ate, 1, Some(304), false)
        ),
        (Err(MalformedTransferEncoding), Err(UnexpectedBody), Err(UnexpectedBody), Err(UnexpectedBody))
    );
}
#[test]
fn binary_http_extended_connect_matrix() {
    use binary_http::{validate_request, BinaryHttpError as BHE};
    let (def, ext) = (SecureConfig::default(), SecureConfig::default().with_allow_extended_connect(true));
    for (pairs, want_proto) in [
        (&[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/chat"), (b":authority", b"server.example.com")][..], b"websocket".as_slice()),
        (&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":path", b"/wt?room=1"), (b":authority", b"wt.example.com:443"), (b"host", b"wt.example.com:443")], b"webtransport"),
        (&[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":path", b"/.well-known/masque/udp/192.0.2.6/443/"), (b":authority", b"proxy.example.org")], b"connect-udp"),
    ] {
        let (buf, hs) = mk_pairs(pairs);
        let head = validate_request::<false, true>(&hs, &buf, (0, 0), &ext).unwrap();
        assert_eq!((validate_request::<false, true>(&hs, &buf, (0, 0), &def), head.protocol.map(|s| s.as_slice(&buf))), (Err(BHE::InvalidPseudoHeader), Some(want_proto)));
        assert!(head.scheme.is_some() && head.path.is_some() && head.authority.is_some());
    }
    let (cbuf, chs) = mk_pairs(&[(b":method", b"CONNECT"), (b":authority", b"a.example:443")]);
    assert_eq!(validate_request::<false, true>(&chs, &cbuf, (0, 0), &ext).unwrap().protocol, None);
    for (pairs, exp) in [
        (&[(b":method".as_slice(), b"GET".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")][..], BHE::InvalidPseudoHeader),
        (&[(b":method", b"POST"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b""), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b"web socket"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b"ws;1"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b"ws\x01"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"x-a", b"1"), (b":protocol", b"websocket")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":path", b"/"), (b":authority", b"a.com")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":authority", b"a.com")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/")], BHE::InvalidPseudoHeader),
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"//evil"), (b":authority", b"a.com")], BHE::HeaderSecurity(MalformedRequestTarget)),
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"content-length", b"0")], BHE::HeaderSecurity(UnexpectedBody)),
        (&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com"), (b"host", b"b.com")], BHE::HeaderSecurity(HostAuthorityMismatch)),
    ] {
        assert_eq!(vreq(pairs, &ext), Err(exp));
    }
    assert_eq!(vreq(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")], &ext.with_max_value(5)), Err(BHE::HeaderSecurity(TooLarge)));
    let (ebuf, ehs) = mk_pairs(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/chat"), (b":authority", b"server.example.com")]);
    let (ehead, chead) = (validate_request::<false, true>(&ehs, &ebuf, (0, 0), &ext).unwrap(), validate_request::<false, true>(&chs, &cbuf, (0, 0), &ext).unwrap());
    let ((r1, w1), (r2, w2), (rc, wc)) = (
        with_sink::<256, _>(|s| binary_http::write_http1_request_head(&ehead, &ehs[ehead.regular_start..], &ebuf, s)),
        with_sink::<256, _>(|s| binary_http::write_http1_request(ehead.method, ehead.authority, ehead.path, ehead.host, &ehs[ehead.regular_start..], &ebuf, s)),
        with_sink::<256, _>(|s| binary_http::write_http1_request_head(&chead, &chs[chead.regular_start..], &cbuf, s)),
    );
    th!(eq (r1, w1.is_empty(), r2, w2.is_empty()) => (Err(BHE::InvalidPseudoHeader), true, Err(BHE::InvalidPseudoHeader), true); (rc, wc.as_slice()) => (Ok(()), b"CONNECT a.example:443 HTTP/1.1\r\nhost: a.example:443\r\n\r\n".as_slice()););
    for bad_auth in [b"a.example".as_slice(), b"0177.0.0.1:443"] {
        let (bb, bh) = mk_pairs(&[(b":method", b"CONNECT"), (b":authority", bad_auth)]);
        assert_eq!(with_sink::<128, _>(|s| binary_http::write_http1_request(bh[0].value, Some(bh[1].value), None, None, &[], &bb, s)).0, Err(BHE::HeaderSecurity(MalformedHost)));
    }
}
#[test]
fn binary_http_ssrf_hosts_spans_and_full_coverage() {
    use binary_http::{
        http1_target_to_path, is_forbidden_header_name, response_framing, validate_request, validate_response, validate_trailers, write_http1_response, BinaryHttpError as BHE, BodyTracker, BodyTrackerError, Framing,
    };
    let (cfg, label64, host256, oob) = (SecureConfig::default(), [[b'a'; 64].as_slice(), b".com"].concat(), [[b'a'; 63].as_slice(), b".", &[b'b'; 63], b".", &[b'c'; 63], b".", &[b'd'; 64]].concat(), [hdr(999, 4, 0, 1)]);
    for bad_host in [b"0177.0.0.1".as_slice(), b"0x7f.0.0.1", b"0x7f000001", b"2130706433", b"127.1", b"127.0.1", b"127.0.0.01", b"example.123", b"foo.999", b"a.0x10", label64.as_slice(), host256.as_slice()] {
        assert_eq!(
            (vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", bad_host)], &cfg), vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"host", bad_host)], &cfg)),
            (Err(BHE::HeaderSecurity(MalformedHost)), Err(BHE::HeaderSecurity(MalformedHost)))
        );
    }
    let (rbuf, rhs) = mk_pairs(&[(b":status", b"200"), (b"content-length", b"5"), (b"x-a", b"1")]);
    let (rh, mut bt) = (validate_response::<false>(&rhs, &rbuf, (0, 0), &cfg).unwrap(), BodyTracker::new(Some(4), 10).unwrap());
    let (r_ok, w_ok) = with_sink::<128, _>(|s| write_http1_response(rh.status, &rhs[rh.regular_start..], &rbuf, s));
    assert!(
        vtrail(&[(b"x-checksum", b"abc")], &cfg).is_ok()
            && is_forbidden_header_name(b"connection")
            && is_forbidden_header_name(b"transfer-encoding")
            && !is_forbidden_header_name(b"x-ok")
            && bt.push(2).is_ok()
            && bt.push(2).is_ok()
            && bt.finish().is_ok()
    );
    th!(eq
        (validate_request::<false, true>(&oob, b"abc", (0, 0), &cfg), validate_response::<false>(&oob, b"abc", (0, 0), &cfg), validate_trailers::<false>(&oob, b"abc", (0, 0), &cfg)) => (Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))), Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))), Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))));
        (rh.status, rh.content_length, response_framing(rh.status, rh.content_length, RequestMethod::Other), response_framing(rh.status, rh.content_length, RequestMethod::Head), response_framing(200, Some(5), RequestMethod::Connect)) => (200, Some(5), Framing::ContentLength(5), Framing::NoBody, Framing::NoBody);
        (r_ok, w_ok.as_slice(), with_sink::<8, _>(|s| write_http1_response(rh.status, &rhs[rh.regular_start..], &rbuf, s)).0, vtrail(&[(b"host", b"a.com")], &cfg)) => (Ok(()), b"HTTP/1.1 200 \r\ncontent-length: 5\r\nx-a: 1\r\n\r\n".as_slice(), Err(BHE::BufferTooSmall), Err(BHE::ForbiddenHeader));
        (http1_target_to_path(b"http://a.com/p?q=1"), http1_target_to_path(b"http://a.com?q=1"), http1_target_to_path(b"http://a.com"), bt.push(1), BodyTracker::new(Some(11), 10).err()) => ((b"".as_slice(), b"/p?q=1".as_slice()), (b"/".as_slice(), b"?q=1".as_slice()), (b"/".as_slice(), b"".as_slice()), Err(BodyTrackerError::ContentLengthMismatch), Some(BodyTrackerError::BodyTooLarge));
    );
}
#[test]
fn te_whitespace_expect_101_and_method_response_framing() {
    let cfg = SecureConfig::default();
    for v in [b"chunked".as_slice(), b" chunked ", b"\tCHUNKED\t", b"  ChUnKeD\t "] {
        assert!(te_chunked(v, false) && te_chunked(v, true));
    }
    for v in [b"".as_slice(), b"   ", b"\t", b"gzip", b" gzip ", b"chunked, chunked"] {
        assert!(!te_chunked(v, false) && !te_chunked(v, true));
    }
    for raw in [b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n".as_slice(), b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nEXPECT:  100-CONTINUE \r\n\r\n"] {
        let (m1, m2, m3) = (req(raw, &cfg, 1, false).unwrap(), req(raw, &cfg, 1, true).unwrap(), feed(raw, &cfg, 1, None).unwrap());
        assert!(m1.has_expect_100_continue() && m2.has_expect_100_continue() && m3.has_expect_100_continue() && SecureOutcome::_from_meta(raw.len(), sp(0, 4), sp(5, 3), 1, 3, m1).has_expect_100_continue());
        parity(raw, 1, &cfg);
    }
    for raw in [b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nExpect: something-else\r\n\r\n".as_slice(), b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n"] {
        assert!(!req(raw, &cfg, 1, false).unwrap().has_expect_100_continue() && !req(raw, &cfg, 1, true).unwrap().has_expect_100_continue() && !feed(raw, &cfg, 1, None).unwrap().has_expect_100_continue());
    }
    let m101 = resp(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", &cfg, 1, Some(101), false).unwrap();
    let m200_cl = resp(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", &cfg, 1, Some(200), false).unwrap();
    let m200_eof = resp(b"HTTP/1.1 200 OK\r\n\r\n", &cfg, 1, Some(200), false).unwrap();
    let m200_ch = resp(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg, 1, Some(200), false).unwrap();
    let (o101, o200_cl, o200_eof) =
        (SecureResponseOutcome::_from_meta(76, 1, 101, sp(13, 2), 2, m101), SecureResponseOutcome::_from_meta(39, 1, 200, sp(13, 2), 1, m200_cl), SecureResponseOutcome::_from_meta(19, 1, 200, sp(13, 2), 0, m200_eof));
    assert!(
        !m101.should_keep_alive_response(1, Some(101))
            && !m101.should_keep_alive_response_for_method(1, Some(101), RequestMethod::Other)
            && !o101.should_keep_alive_for_method(RequestMethod::Other)
            && o200_cl.should_keep_alive_for_method(RequestMethod::Other)
            && o200_cl.should_keep_alive_for_method(RequestMethod::Head)
            && !o200_cl.should_keep_alive_for_method(RequestMethod::Connect)
            && !o200_eof.should_keep_alive_for_method(RequestMethod::Other)
            && o200_eof.should_keep_alive_for_method(RequestMethod::Head)
            && m200_cl.should_keep_alive_response_for_method(1, Some(403), RequestMethod::Connect)
    );
    assert_eq!(
        (
            o101.response_framing(RequestMethod::Other),
            o200_cl.response_framing(RequestMethod::Other),
            o200_cl.response_framing(RequestMethod::Head),
            o200_cl.response_framing(RequestMethod::Connect),
            o200_eof.response_framing(RequestMethod::Other),
            o200_eof.response_framing(RequestMethod::Head),
            m200_ch.response_framing(Some(200), RequestMethod::Other),
            m200_ch.response_framing(Some(200), RequestMethod::Head),
            m200_cl.response_framing(Some(403), RequestMethod::Connect)
        ),
        (
            ResponseFraming::NoBody,
            ResponseFraming::ContentLength(10),
            ResponseFraming::NoBody,
            ResponseFraming::NoBody,
            ResponseFraming::CloseDelimited,
            ResponseFraming::NoBody,
            ResponseFraming::Chunked,
            ResponseFraming::NoBody,
            ResponseFraming::ContentLength(10)
        )
    );
}
#[test]
fn huffman_and_prefixed_int_and_shared_tables() {
    use huffman::{huffman_decode_into_slice, huffman_encode_into, huffman_encode_into_slice, huffman_encode_shorter, huffman_encoded_len, HuffmanError};
    use prefixed_int::{decode, encode_into, encoded_len, PrefixedIntError};
    assert_eq!((TOKEN_MAP, HEX_LUT[b'0' as usize], HEX_LUT[b'a' as usize], HEX_LUT[b'F' as usize], HEX_LUT[b'g' as usize]), (TE_TOKEN_CHARS, 0, 10, 15, 0xFF));
    let (long_ascii, all_bytes): (Vec<u8>, Vec<u8>) = (b"https://api.example.com/v1/resources/items?page=1&limit=100&sort=desc&filter=active&token=abcdef0123456789".repeat(3), (0u8..=255).collect());
    for input in [b"".as_slice(), b"a", b"www.example.com", b"no-cache", b"custom-key", b"/sample/path", long_ascii.as_slice(), all_bytes.as_slice()] {
        let mut enc_arr = vec![0u8; huffman_encoded_len(input) + 8];
        let mut sink = SliceSink::new(&mut enc_arr);
        huffman_encode_into(input, &mut sink).unwrap();
        let (enc, mut slice_buf, mut dec_slice) = (sink.as_slice().to_vec(), vec![0u8; sink.len()], vec![0u8; input.len()]);
        assert_eq!(
            (enc.len(), huffman_encode_into_slice(input, &mut slice_buf), slice_buf.as_slice(), huffman_decode_into_slice(&enc, &mut dec_slice), dec_slice.as_slice()),
            (huffman_encoded_len(input), Some(enc.len()), enc.as_slice(), Ok(input.len()), input)
        );
        #[cfg(feature = "alloc")]
        {
            let (mut vec_enc, mut dec) = (Vec::new(), Vec::new());
            huffman::huffman_encode(input, &mut vec_enc);
            huffman::huffman_decode(&enc, &mut dec, input.len() + 16).unwrap();
            assert_eq!((vec_enc.as_slice(), dec.as_slice()), (enc.as_slice(), input));
        }
    }
    let (mut shorter_arr, mut err_slice, mut enc_ex_arr, mut small_dec, mut arr) = ([0u8; 64], [0u8; 64], [0u8; 32], [0u8; 4], [0u8; 16]);
    let (mut shorter, mut enc_ex_sink, mut s) = (SliceSink::new(&mut shorter_arr), SliceSink::new(&mut enc_ex_arr), SliceSink::new(&mut arr));
    assert!(huffman_encode_shorter(b"www.example.com", &mut shorter).is_some());
    let before = shorter.len();
    huffman_encode_into(b"www.example.com", &mut enc_ex_sink).unwrap();
    assert_eq!(
        (
            huffman_encode_shorter(&[0u8; 8], &mut shorter),
            shorter.len(),
            huffman_decode_into_slice(&[0xff, 0xff, 0xff, 0xff], &mut err_slice),
            huffman_decode_into_slice(&[0xff], &mut err_slice),
            huffman_decode_into_slice(enc_ex_sink.as_slice(), &mut small_dec)
        ),
        (None, before, Err(HuffmanError::InvalidCode), Err(HuffmanError::InvalidCode), Err(HuffmanError::OutputTooLarge))
    );
    #[cfg(feature = "alloc")]
    {
        let mut err_out = Vec::new();
        assert_eq!(
            (huffman::huffman_decode(&[0xff, 0xff, 0xff, 0xff], &mut err_out, 64), huffman::huffman_decode(enc_ex_sink.as_slice(), &mut err_out, 4), err_out.is_empty()),
            (Err(HuffmanError::InvalidCode), Err(HuffmanError::OutputTooLarge), true)
        );
    }
    for (val, bits, exp) in [(10u64, 5u8, &[10u8][..]), (1337, 5, &[31, 154, 10]), (42, 8, &[42])] {
        s.clear();
        encode_into(val, bits, 0, &mut s).unwrap();
        assert_eq!((s.as_slice(), decode(s.as_slice(), bits)), (exp, Ok((val, exp.len()))));
    }
    for bits in 1u8..=8 {
        let mask = ((1u16 << bits) - 1) as u64;
        for val in [0, 1, mask.saturating_sub(1), mask, mask + 1, 127, 128, 16384, u32::MAX as u64, u64::MAX] {
            s.clear();
            encode_into(val, bits, 0, &mut s).unwrap();
            assert_eq!((s.len(), decode(s.as_slice(), bits)), (encoded_len(val, bits), Ok((val, s.len()))));
            #[cfg(feature = "alloc")]
            {
                let mut v = Vec::new();
                prefixed_int::encode(val, bits, 0, &mut v);
                assert_eq!(v.as_slice(), s.as_slice());
            }
        }
    }
    assert_eq!(
        (decode(&[], 5), decode(&[0x1f], 5), decode(&[0x1f, 0x80], 5), decode(&[0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02], 5), decode(&[0x00], 0), decode(&[0x00], 9)),
        (Err(PrefixedIntError::Incomplete), Err(PrefixedIntError::Incomplete), Err(PrefixedIntError::Incomplete), Err(PrefixedIntError::Overflow), Err(PrefixedIntError::Overflow), Err(PrefixedIntError::Overflow))
    );
    assert!(!format!("{}", PrefixedIntError::Incomplete).is_empty() && !format!("{}", PrefixedIntError::Overflow).is_empty());
}
#[test]
fn relocated_swar_host_value_and_trim_parity() {
    let value_control_free_scalar = |s: &[u8]| s.iter().all(|&b| (b == 9 || b > 31) && b != 127);
    let is_unres = |b: u8| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=');
    let hex2_ok = |s: &[u8], i: usize| s.get(i + 1..i + 3).is_some_and(|x| (HEX_LUT[x[0] as usize] | HEX_LUT[x[1] as usize]) != 0xFF);
    let parse_port = |p: &[u8]| p.is_empty() || (p.len() <= 5 && parse_content_length(p).is_some_and(|n| n <= 65_535));
    let ipv4_emb = |s: &[u8]| {
        let mut n = 0;
        (7..=15).contains(&s.len())
            && s.split(|&b| b == b'.').all(|p| {
                n += 1;
                (1..=3).contains(&p.len()) && (p.len() == 1 || p[0] != b'0') && parse_content_length(p).is_some_and(|v| v <= 255)
            })
            && n == 4
    };
    let ipv6_valid = |s: &[u8]| {
        if s.is_empty() || s.contains(&b'%') {
            return false;
        }
        let (l, r) = s.windows(2).position(|w| w == b"::").map_or((s, None), |p| (&s[..p], Some(&s[p + 2..])));
        if r.is_some_and(|x| x.windows(2).any(|w| w == b"::")) {
            return false;
        }
        let mut g = 0usize;
        for (i, h) in [Some(l), r].into_iter().enumerate() {
            let Some(h) = h.filter(|x| !x.is_empty()) else { continue };
            let (lh, mut it) = (i == 1 || r.is_none(), h.split(|&b| b == b':').peekable());
            while let Some(seg) = it.next() {
                let v4 = lh && it.peek().is_none() && seg.contains(&b'.');
                g += if v4 && ipv4_emb(seg) {
                    2
                } else if !v4 && (1..=4).contains(&seg.len()) && seg.iter().all(u8::is_ascii_hexdigit) {
                    1
                } else {
                    return false;
                };
            }
        }
        if r.is_some() {
            g < 8
        } else {
            g == 8
        }
    };
    let ref_ip_part = |p: &[u8]| -> Option<(u64, bool)> {
        let (r, d, dec) = if p.len() >= 2 && p[0] == b'0' && (p[1] | 0x20) == b'x' {
            (16u32, &p[2..], false)
        } else if p.len() > 1 && p[0] == b'0' {
            (8, p, false)
        } else {
            (10, p, true)
        };
        (!d.is_empty()).then(|| d.iter().try_fold(0u64, |v, &b| v.checked_mul(r as u64)?.checked_add((b as char).to_digit(r)? as u64)).map(|v| (v, dec))).flatten()
    };
    let ref_host_valid = |v: &[u8]| -> bool {
        if v.is_empty() || v.len() > 255 || !v.iter().all(|&b| is_unres(b) || matches!(b, b'%' | b':' | b'[' | b']')) {
            return false;
        }
        if v[0] == b'[' {
            let Some(c) = v.iter().position(|&b| b == b']').filter(|&c| c > 1) else { return false };
            return ipv6_valid(&v[1..c]) && (c + 1 == v.len() || (v[c + 1] == b':' && parse_port(&v[c + 2..])));
        }
        if v.iter().any(|&b| b == b'[' || b == b']') {
            return false;
        }
        let (h, p) = v.iter().position(|&b| b == b':').map_or((v, None), |c| (&v[..c], Some(&v[c + 1..])));
        if p.is_some_and(|x| x.contains(&b':') || !parse_port(x)) || h.is_empty() {
            return false;
        }
        let has_trailing_dot = h.len() > 1 && h[h.len() - 1] == b'.';
        let h = if has_trailing_dot { &h[..h.len() - 1] } else { h };
        let parts: Vec<&[u8]> = h.split(|&b| b == b'.').collect();
        if let Some(ps) = (parts.len() <= 4 && !parts.iter().any(|x| x.is_empty())).then(|| parts.iter().map(|x| ref_ip_part(x)).collect::<Option<Vec<_>>>()).flatten() {
            let (n, all_dec) = (ps.len(), ps.iter().all(|x| x.1));
            if ps[..n - 1].iter().all(|x| x.0 <= 255) && ps[n - 1].0 < 256u64.pow((5 - n) as u32) && !(n == 4 && all_dec) {
                return false;
            }
        }
        let last = *parts.last().unwrap();
        let ok4 = !has_trailing_dot
            && parts.len() == 4
            && parts.iter().all(|x| (1..=3).contains(&x.len()) && x.iter().all(u8::is_ascii_digit) && (x.len() == 1 || x[0] != b'0') && x.iter().fold(0u32, |a, &b| a * 10 + (b - b'0') as u32) <= 255);
        if (ref_ip_part(last).is_some() || (!last.is_empty() && last.iter().all(u8::is_ascii_digit)) || (last.len() >= 2 && last[0] == b'0' && (last[1] | 0x20) == b'x')) && !ok4 {
            return false;
        }
        parts.iter().all(|l| {
            (1..=63).contains(&l.len()) && {
                let mut i = 0;
                while i < l.len() {
                    i += if l[i] == b'%' {
                        if !hex2_ok(l, i) {
                            return false;
                        }
                        let v = (HEX_LUT[l[i + 1] as usize] << 4) | HEX_LUT[l[i + 2] as usize];
                        if v < 0x20 || v == 0x7f {
                            return false;
                        }
                        3
                    } else {
                        1
                    };
                }
                true
            }
        })
    };
    for len in 1..=65usize {
        let mut h = vec![b'a'; len];
        assert_eq!(host_valid(&h), ref_host_valid(&h));
        h[len - 1] = b'.';
        assert_eq!(host_valid(&h), ref_host_valid(&h));
    }
    for bd in [7usize, 15, 16, 23, 31, 32, 47, 59] {
        let mut h = vec![b'a'; bd + 4];
        (h[bd], h[bd + 1]) = (b'.', b'.');
        assert!(!host_valid(&h) && !ref_host_valid(&h));
        h[bd + 1..bd + 4].copy_from_slice(b"123");
        assert!(!host_valid(&h) && !ref_host_valid(&h));
        h.extend_from_slice(b":443");
        assert!(!host_valid(&h) && !ref_host_valid(&h));
    }
    let (chars, mut st) = (b"0123456789abcdefxX.:[]%-_aAzZ", 0x243F6A8885A308D3u64);
    let mut next = || {
        st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (st >> 33) as usize
    };
    for _ in 0..if cfg!(debug_assertions) { 1_000 } else { 80_000 } {
        let h: Vec<u8> = (0..next() % 110).map(|_| chars[next() % chars.len()]).collect();
        assert_eq!(host_valid(&h), ref_host_valid(&h));
    }
    for len in (0..=16usize).chain([17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 96, 217]) {
        let base = vec![b'a'; len];
        assert!(value_control_free(&base));
        for pos in (len > 0).then(|| [0, len / 2, len - 1]).into_iter().flatten() {
            for b in 0u8..=255 {
                let mut v = base.clone();
                v[pos] = b;
                assert_eq!(value_control_free(&v), value_control_free_scalar(&v));
            }
        }
    }
    let alpha = b" \ta\r\n\x0b";
    for len in 0..=4usize {
        for mut idx in 0..alpha.len().pow(len as u32) {
            let mut v = vec![0u8; len];
            for x in &mut v {
                (*x, idx) = (alpha[idx % alpha.len()], idx / alpha.len());
            }
            let s = v.iter().position(|b| !matches!(b, b' ' | b'\t')).unwrap_or(len);
            let e = v[s..].iter().rposition(|b| !matches!(b, b' ' | b'\t')).map_or(s, |i| s + i + 1);
            assert_eq!(trim_ows(&v), &v[s..e]);
        }
    }
}
#[test]
fn binary_http_vectorized_boundaries_and_host_short_circuit() {
    use binary_http::BinaryHttpError as BHE;
    let (cfg, lus) = (SecureConfig::default(), SecureConfig::default().with_strict_no_underscores(false));
    for len in 1..=40usize {
        let (name, val) = (vec![b'a'; len], vec![b'v'; len]);
        assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com"), (&name, &val)], &cfg).is_ok());
        for &ows in b" \t" {
            let (mut lead, mut trail) = (val.clone(), val.clone());
            (lead[0], trail[len - 1]) = (ows, ows);
            assert_eq!(
                (vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&name, &lead)], &cfg), vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&name, &trail)], &cfg)),
                (Err(BHE::InvalidHeaderValue), Err(BHE::InvalidHeaderValue))
            );
        }
        let (mut up, mut us) = (name.clone(), name.clone());
        (up[len / 2], us[len - 1]) = (b'A', b'_');
        assert_eq!(
            (
                vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&up, b"1")], &cfg),
                vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&us, b"1")], &cfg),
                vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&us, b"1")], &lus).is_ok()
            ),
            (Err(BHE::InvalidHeaderName), Err(BHE::HeaderSecurity(UnderscoreInHeaderName)), true)
        );
        if len >= 3 {
            for &okb in &[b'\t', 0x80u8, 0xff] {
                let mut mv = val.clone();
                mv[len / 2] = okb;
                assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&name, &mv)], &cfg).is_ok());
            }
        }
    }
    for (auth, host, ok) in [
        (b"api.example.com:443".as_slice(), b"api.example.com:443".as_slice(), true),
        (b"api.example.com:443", b"API.EXAMPLE.COM:443", true),
        (b"[2001:db8::1]:8443", b"[2001:db8::1]:8443", true),
        (b"api.example.com", b"other.example.com", false),
    ] {
        assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", auth), (b"host", host)], &cfg).is_ok(), ok);
    }
    let long_v = vec![b'z'; 40];
    assert!(
        vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-empty", b"")], &cfg).is_ok()
            && vresp(&[(b":status", b"200"), (b"x-long-header-name-0123", &long_v)], &cfg).is_ok()
            && vtrail(&[(b"x-trailer-name-01234567", &long_v)], &cfg).is_ok()
    );
    assert_eq!(
        (
            vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"content_length", b"5")], &lus),
            vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a23456789012345..com")], &cfg)
        ),
        (Err(BHE::HeaderSecurity(UnderscoreInHeaderName)), Err(BHE::HeaderSecurity(MalformedHost)))
    );
}
#[test]
fn bytesink_headmeta_and_framing_pair_api() {
    let (mut buf, hm, cfg) = ([0xAAu8; 6], HeadMeta::new(HeadMeta::METHOD_CONNECT, true, 1), SecureConfig::default());
    let mut s = SliceSink::new(&mut buf);
    assert!(s.is_empty() && s.remaining() == 6);
    s.push_byte(1).unwrap();
    s.push_slice(&[2, 3]).unwrap();
    s.try_extend_zeros(2).unwrap();
    th!(eq s.as_slice() => &[1, 2, 3, 0, 0]; s.try_extend_from_slice(&[9, 9]) => Err(SinkOverflow); s.as_slice() => &[1, 2, 3, 0, 0];);
    s.truncate(2);
    th!(eq s.into_written() => &[1, 2]; !format!("{}", SinkOverflow).is_empty() => true;);
    th!(all hm.is_known_method() && hm.is_connect() && hm.strict_crlf && hm.leading_empty_lines == 1; !HeadMeta::new(HeadMeta::METHOD_UNKNOWN, false, 0).is_known_method(););
    for (c, is_resp, st, pairs, exp) in [
        (cfg, false, None, &[(b"Content-Length".as_slice(), b"  42 \t".as_slice())][..], Ok((Some(42), false))),
        (cfg.with_allow_te_list(true), false, None, &[(b"Transfer-Encoding", b"gzip"), (b"Transfer-Encoding", b"chunked")], Ok((None, true))),
        (cfg, false, None, &[(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")], Err(ContentLengthAndTransferEncoding)),
        (cfg, false, None, &[(b"X_Bad", b"1")], Err(UnderscoreInHeaderName)),
        (cfg, true, Some(204), &[(b"Content-Length", b"5")], Err(UnexpectedBody)),
        (cfg, true, Some(304), &[(b"Content-Length", b"5")], Ok((Some(5), false))),
    ] {
        let mut fr = if is_resp { FramingState::new_response(&c) } else { FramingState::new(&c) };
        for &(n, v) in pairs {
            fr.header_pair(n, v, 1);
        }
        assert_eq!(fr.finish_framing(1, st), exp);
    }
    let (mut sbuf, mut tiny) = ([0u8; 256], [0u8; 2]);
    let (mut ss, mut ts) = (SliceSink::new(&mut sbuf), SliceSink::new(&mut tiny));
    binary_http::encode_string_prefixed(b"www.example.com", 7, 0x80, 0x00, true, &mut ss).unwrap();
    assert!((ss.as_slice()[0] & 0x80) != 0 && binary_http::encode_string_prefixed(b"www.example.com", 7, 0x80, 0x00, true, &mut ts) == Err(SinkOverflow));
}
#[cfg(feature = "alloc")]
#[test]
fn shared_binary_http_codec_fieldblock_arena_and_index() {
    use binary_http::{decode_string_prefixed, encode_string_prefixed, fast_hash_pair, fast_hash_slice, DynamicArena, FieldBlock, IndexingMode, StringCodecError, TwoWayIndex};
    assert!(IndexingMode::default() == IndexingMode::Indexed && !format!("{}", StringCodecError::Incomplete).is_empty() && !format!("{}", StringCodecError::InvalidHuffman).is_empty());
    let long_s = b"https://example.com/api/v1/items/list?filter=active&sort=desc&cursor=0123456789abcdef".repeat(3);
    for input in [b"".as_slice(), b"a", b"www.example.com", long_s.as_slice()] {
        for use_huff in [false, true] {
            let (mut enc, mut dec) = (Vec::new(), Vec::new());
            encode_string_prefixed(input, 7, 0x80, 0x00, use_huff, &mut enc).unwrap();
            assert_eq!((decode_string_prefixed(&enc, 7, 0x80, &mut dec, input.len() + 16), dec.as_slice()), (Ok(enc.len()), input));
        }
    }
    let mut fb = FieldBlock::new();
    assert!(fb.is_empty());
    fb.push_with_flags(b":method", b"GET", false, true, false);
    fb.push_packed_pair(b"x-testval", 6, true, false, true);
    fb.push_lower_name(b"X-Mixed", b"Ok");
    fb.push_prefixed(b":path", b"/", b"index.html");
    assert_eq!(
        (fb.len(), fb.get(0), fb.get(1), fb.get(2), fb.get(3), fb.static_masks(), fb.is_never_indexed(0), fb.is_never_indexed(1)),
        (
            4,
            Some((b":method".as_slice(), b"GET".as_slice())),
            Some((b"x-test".as_slice(), b"val".as_slice())),
            Some((b"x-mixed".as_slice(), b"Ok".as_slice())),
            Some((b":path".as_slice(), b"/index.html".as_slice())),
            (1 << 1, 1 << 0),
            false,
            true
        )
    );
    let mut enc_s = Vec::new();
    encode_string_prefixed(b"www.example.com", 7, 0x80, 0x00, true, &mut enc_s).unwrap();
    let (sp_dec, used) = fb.decode_string_into::<7, 0x80>(&enc_s, 64).unwrap();
    assert_eq!((used, sp_dec.as_slice(fb.buffer())), (enc_s.len(), b"www.example.com".as_slice()));
    for i in 0..70usize {
        fb.push_with_flags(b"x-hdr", &[b'x'; 20], false, false, i == 66);
    }
    assert!(fb.len() == 74 && fb.is_never_indexed(70) && !fb.is_never_indexed(69));
    fb.clear();
    assert!(fb.is_empty() && fb.buffer().is_empty() && fb.static_masks() == (0, 0));
    let mut arena: DynamicArena<u32> = DynamicArena::new(96);
    let (a0, a1) = (arena.insert(b"x-a", b"1111111111", 0, false).unwrap(), arena.insert(b"x-b", b"2222222222", 0, false).unwrap());
    *arena.meta_mut_absolute(a1).unwrap() = 3;
    assert_eq!(
        (a0, a1, arena.len(), arena.size(), arena.get_newest(0), arena.get_newest(1), arena.get_absolute_meta(a1).unwrap().meta),
        (0, 1, 2, 90, Some((b"x-b".as_slice(), b"2222222222".as_slice())), Some((b"x-a".as_slice(), b"1111111111".as_slice())), 3)
    );
    let a2 = arena.insert_from_self(1, Some(&[b'z'; 20]), 0).unwrap();
    assert_eq!((a2, arena.get_absolute(a0), arena.get_absolute(a2)), (2, None, Some((b"x-a".as_slice(), [b'z'; 20].as_slice()))));
    let a3 = arena.insert_from_self(0, Some(&[b'y'; 60]), 0).unwrap();
    assert_eq!((a3, arena.len(), arena.get_absolute(a3)), (3, 1, Some((b"x-a".as_slice(), [b'y'; 60].as_slice()))));
    assert!(arena.insert(b"big", &[b'q'; 100], 0, true).is_none() && arena.is_empty());
    let (mut idx, h) = (TwoWayIndex::new(64), fast_hash_pair(b"host", b"example.com") as usize);
    assert!(idx.is_empty() && fast_hash_slice(b"host") != 0);
    idx.insert(h, 1);
    idx.insert(h, 2);
    assert_eq!(idx.get(h), [2, 1]);
    idx.insert(h, 3);
    assert_eq!(idx.get(h), [3, 2]);
    idx.clear();
    assert_eq!(idx.get(h), [0, 0]);
}
#[test]
fn static_mask_validation_and_101_keep_alive() {
    use binary_http::{validate_response, validate_trailers, BinaryHttpError as BHE};
    let (cfg, all_static) = (SecureConfig::default(), (u64::MAX, u64::MAX));
    for &(bad_name, bad_val) in &[
        (b"transfer-encoding".as_slice(), b"chunked".as_slice()),
        (b"connection", b"keep-alive"),
        (b"keep-alive", b"timeout=5"),
        (b"proxy-connection", b"keep-alive"),
        (b"upgrade", b"h2c"),
        (b"te", b"gzip"),
        (b"te", b"trailers, deflate"),
        (b"te", b""),
    ] {
        assert_eq!(vreq_static(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (bad_name, bad_val)], &cfg), Err(BHE::ForbiddenHeader));
        let ((sb, sh), (tb, th)) = (mk_pairs(&[(b":status", b"200"), (bad_name, bad_val)]), mk_pairs(&[(bad_name, bad_val)]));
        assert_eq!((validate_response::<true>(&sh, &sb, all_static, &cfg), validate_trailers::<true>(&th, &tb, all_static, &cfg)), (Err(BHE::ForbiddenHeader), Err(BHE::ForbiddenHeader)));
    }
    assert!(vreq_static(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"te", b"trailers")], &cfg).is_ok());
    assert_eq!(vreq_static(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-a", b"1"), (b":authority", b"example.com")], &cfg), Err(BHE::InvalidPseudoHeader));
    assert_eq!(vreq_static(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"", b"v")], &cfg), Err(BHE::InvalidHeaderName));
    let r101_11 = b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
    let o101_11 = SecureResponseOutcome::_from_meta(r101_11.len(), 1, 101, sp(13, 19), 2, validate_response_headers(r101_11, &[hdr(34, 10, 46, 7), hdr(55, 7, 64, 9)], &cfg, 1, Some(101)).unwrap());
    assert!(!o101_11.should_keep_alive() && !o101_11.should_keep_alive_for_method(RequestMethod::Other) && o101_11.is_protocol_upgrade());
    let r101_10 = b"HTTP/1.0 101 Switching Protocols\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
    let o101_10 = SecureResponseOutcome::_from_meta(r101_10.len(), 0, 101, sp(13, 19), 2, validate_response_headers(r101_10, &[hdr(34, 10, 46, 19), hdr(67, 7, 76, 9)], &cfg, 0, Some(101)).unwrap());
    assert!(!o101_10.should_keep_alive());
    let r204 = b"HTTP/1.1 204 No Content\r\n\r\n";
    assert!(SecureResponseOutcome::_from_meta(r204.len(), 1, 204, sp(13, 10), 0, validate_response_headers(r204, &[], &cfg, 1, Some(204)).unwrap()).should_keep_alive());
}
#[test]
fn host_valid_dot_boundaries_and_huffman_encode_decode() {
    use marbhttp_header_secure::huffman::{huffman_decode_into_slice, huffman_encode_into, huffman_encode_into_slice, huffman_encode_shorter, huffman_encoded_len, HuffmanError};
    for &good in &[b"www.kittyhell.com".as_slice(), b"a234567890123456", b"a234567.b234567.c234567.d2345678", b"www.kittyhell.com.", b"sub.domain.example.com:443"] {
        assert!(host_valid(good));
    }
    for sl in 16..=32usize {
        let base = vec![b'a'; sl];
        assert!(host_valid(&base));
        for dot_pos in 1..sl - 1 {
            let mut one = base.clone();
            one[dot_pos] = b'.';
            assert!(host_valid(&one));
            one[dot_pos + 1] = b'0';
            assert_eq!(host_valid(&one), dot_pos + 2 < sl);
            one[dot_pos + 1..].fill(b'0');
            assert!(!host_valid(&one));
        }
        for dup_pos in 0..sl - 1 {
            let mut dup = base.clone();
            (dup[dup_pos], dup[dup_pos + 1]) = (b'.', b'.');
            assert!(!host_valid(&dup));
        }
    }
    for pos in [7usize, 15, 23] {
        let mut h = [b'a'; 32];
        (h[pos], h[pos + 1]) = (b'.', b'.');
        assert!(!host_valid(&h));
    }
    let pattern = b"https://www.kittyhell.com/api/v2/headers?cache=no-store&accept=application/json&token=0123456789abcdef";
    for len in [0usize, 1, 17, 32, 33, 48, 60, 63, 64, 65, 80, 95, 96, 97, pattern.len()] {
        let (src, mut sbuf, mut slice_enc, mut dec_buf, mut shorter_buf) = (&pattern[..len], [0u8; 256], [0u8; 256], [0u8; 256], [0u8; 256]);
        let mut sink = SliceSink::new(&mut sbuf);
        huffman_encode_into(src, &mut sink).unwrap();
        let enc = sink.as_slice();
        assert_eq!((enc.len(), huffman_encode_into_slice(src, &mut slice_enc[..enc.len()]), &slice_enc[..enc.len()]), (huffman_encoded_len(src), Some(enc.len()), enc));
        let n = huffman_decode_into_slice(enc, &mut dec_buf).unwrap();
        assert_eq!(&dec_buf[..n], src);
        if !enc.is_empty() {
            assert_eq!(huffman_encode_into_slice(src, &mut slice_enc[..enc.len() - 1]), None);
            let mut small = [0u8; 256];
            assert_eq!(huffman_encode_into(src, &mut SliceSink::new(&mut small[..enc.len() - 1])), Err(SinkOverflow));
        }
        let mut shorter_sink = SliceSink::new(&mut shorter_buf);
        let res = huffman_encode_shorter(src, &mut shorter_sink);
        if enc.len() < src.len() {
            assert_eq!((res, shorter_sink.as_slice()), (Some(enc.len()), enc));
        } else {
            assert_eq!((res, shorter_sink.is_empty()), (None, true));
        }
        #[cfg(feature = "alloc")]
        {
            use marbhttp_header_secure::huffman::{huffman_decode, huffman_encode};
            let (mut vec_enc, mut vec_dec) = (Vec::new(), Vec::new());
            huffman_encode(src, &mut vec_enc);
            huffman_decode(enc, &mut vec_dec, len).unwrap();
            assert_eq!((vec_enc.as_slice(), vec_dec.as_slice()), (enc, src));
            if len > 0 {
                let mut tight = Vec::new();
                assert_eq!((huffman_decode(enc, &mut tight, len - 1), tight.is_empty()), (Err(HuffmanError::OutputTooLarge), true));
            }
        }
    }
    let (heavy_30bit, mut hbuf, mut hdec) = ([b'\n', b'\r', 0x16, b'a', b'\n', b'\r', 0x16, 0x00, 0xff, b'\n', b'\r', 0x16], [0u8; 128], [0u8; 64]);
    let mut hsink = SliceSink::new(&mut hbuf);
    huffman_encode_into(&heavy_30bit, &mut hsink).unwrap();
    let hn = huffman_decode_into_slice(hsink.as_slice(), &mut hdec).unwrap();
    assert_eq!((hsink.len(), &hdec[..hn]), (huffman_encoded_len(&heavy_30bit), heavy_30bit.as_slice()));
    assert_eq!(huffman_decode_into_slice(&[0x00], &mut hdec), Err(HuffmanError::InvalidCode));
}
#[test]
fn security_hardening_and_outbound_encoder_suite() {
    use binary_http::{http1_target_to_path, validate_request, write_http1_request, write_http1_response, BinaryHttpError as BHE};
    th!(eq http1_target_to_path(b"https://a.com/p?q=1") => (b"".as_slice(), b"/p?q=1".as_slice()); http1_target_to_path(b"HTTPS://a.com?q=1") => (b"/".as_slice(), b"?q=1".as_slice()); http1_target_to_path(b"https://a.com") => (b"/".as_slice(), b"".as_slice()););
    let strict_auth = SecureConfig::default().with_require_authority_or_host(true);
    for sch in [b"https".as_slice(), b"http"] {
        assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", sch), (b":path", b"/")], &strict_auth), Err(BHE::HeaderSecurity(MissingHost)));
    }
    for hdr in [(b"host".as_slice(), b"example.com".as_slice()), (b":authority", b"example.com")] {
        assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), hdr], &strict_auth).is_ok());
    }
    let (mut tiny_pi, mut claim_arr) = ([0u8; 1], [0u8; 16]);
    let (mut s_pi, mut claim_sink) = (SliceSink::new(&mut tiny_pi), SliceSink::new(&mut claim_arr));
    th!(eq prefixed_int::encode_into(1337, 5, 0, &mut s_pi) => Err(SinkOverflow); s_pi.is_empty() => true; prefixed_int::encode_into(1, 0, 0, &mut s_pi) => Err(SinkOverflow); prefixed_int::encode_into(1, 9, 0, &mut s_pi) => Err(SinkOverflow); prefixed_int::encoded_len(1, 0) => 0; prefixed_int::encoded_len(1, 9) => 0;);
    let dyn_sink: &mut dyn ByteSink = &mut claim_sink;
    dyn_sink.try_claim_slice(4).unwrap().copy_from_slice(b"test");
    assert!(dyn_sink.len() == 4 && dyn_sink.try_claim_slice(20).is_none());
    let (cb, ch) = mk_pairs(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"cookie", b"a=1"), (b"x-k", b"v"), (b"cookie", b"b=2")]);
    let head = validate_request::<false, true>(&ch, &cb, (0, 0), &strict_auth).unwrap();
    let ((r_mc, w_mc), (r_sh, w_sh), (r_rp, w_rp)) = (
        with_sink::<128, _>(|s| write_http1_request(head.method, head.authority, head.path, head.host, &ch[head.regular_start..], &cb, s)),
        with_sink::<10, _>(|s| write_http1_request(head.method, head.authority, head.path, head.host, &ch[head.regular_start..], &cb, s)),
        with_sink::<128, _>(|s| write_http1_response(200, &ch[head.regular_start..], &cb, s)),
    );
    assert_eq!(
        (r_mc, w_mc.as_slice(), r_sh, w_sh.is_empty(), r_rp, w_rp.as_slice()),
        (Ok(()), b"GET / HTTP/1.1\r\nhost: a.com\r\nx-k: v\r\ncookie: a=1; b=2\r\n\r\n".as_slice(), Err(BHE::BufferTooSmall), true, Ok(()), b"HTTP/1.1 200 \r\nx-k: v\r\ncookie: a=1; b=2\r\n\r\n".as_slice())
    );
    let (cfg, mut req_arr, mut resp_buf) = (SecureConfig::default(), [0u8; 256], [0u8; 128]);
    assert_eq!((canonical_reason(200), canonical_reason(404), canonical_reason(503), canonical_reason(599)), ("OK", "Not Found", "Service Unavailable", ""));
    let (mut req_buf, mut resp_sink) = (SliceSink::new(&mut req_arr), SliceSink::new(&mut resp_buf));
    let n = encode_http1_request_head(b"GET", b"/v1/items?a=1", &[(b"Host", b"api.example.com"), (b"Accept", b"application/json")], &cfg, &mut req_buf).unwrap();
    let rn = encode_http1_response_head(201, &[(b"Content-Length", b"5"), (b"Content-Type", b"text/plain")], &cfg, &mut resp_sink).unwrap();
    th!(eq (n, req_buf.as_slice()) => (req_buf.len(), b"GET /v1/items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\n\r\n".as_slice()); encode_http1_request_head(b"GET", b"/", &[(b"Host", b"a.com"), (b"X-Inj", b"1\r\nEvil: 2")], &cfg, &mut req_buf) => Err(Http1EncodeError::Security(MalformedHeaderValue)); encode_http1_request_head(b"GET", b"/", &[(b"Accept", b"*/*")], &cfg, &mut req_buf) => Err(Http1EncodeError::Security(MissingHost)); (rn, resp_sink.as_slice()) => (resp_sink.len(), b"HTTP/1.1 201 Created\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\n".as_slice()); encode_http1_response_head(204, &[(b"Content-Length", b"5")], &cfg, &mut resp_sink) => Err(Http1EncodeError::Security(UnexpectedBody)); encode_http1_response_head(99, &[], &cfg, &mut resp_sink) => Err(Http1EncodeError::Security(Parse(ParseError::Invalid))););
    assert!(!format!("{}", Http1EncodeError::BufferTooSmall).is_empty() && core::error::Error::source(&Http1EncodeError::Security(MissingHost)).is_some());
    #[cfg(feature = "alloc")]
    {
        use binary_http::{FieldBlock, StringCodecError};
        let big_ascii = b"https://api.example.com/v1/resources/items?page=1&limit=100&sort=desc&token=abcdef0123456789".repeat(8);
        let (mut enc_big, mut dec_big, mut dos_wire, mut fb) = (Vec::new(), Vec::new(), Vec::new(), FieldBlock::new());
        assert_eq!(huffman::huffman_encode_shorter(&big_ascii, &mut enc_big).unwrap(), enc_big.len());
        huffman::huffman_decode(&enc_big, &mut dec_big, big_ascii.len()).unwrap();
        prefixed_int::encode(4096, 7, 0x80, &mut dos_wire);
        dos_wire.extend(core::iter::repeat_n(0x00u8, 4096));
        assert_eq!((dec_big, fb.decode_string_into::<7, 0x80>(&dos_wire, 64)), (big_ascii, Err(StringCodecError::TooLarge)));
    }
}
#[test]
fn priority_expected_body_len_write_atomic_and_verify_http1() {
    use binary_http::{expected_response_body_len, verify_http1_request_head, write_atomic, ExtensiblePriority, RequestMethod};
    for (raw, exp) in [
        (b"".as_slice(), Some(ExtensiblePriority::default())),
        (b"u=0, i", Some(ExtensiblePriority { urgency: 0, incremental: true })),
        (b"u=7;foo=bar, i=?0;baz", Some(ExtensiblePriority { urgency: 7, incremental: false })),
        (b"u=1, i=?1", Some(ExtensiblePriority { urgency: 1, incremental: true })),
        (b"u=9, unknown=1", Some(ExtensiblePriority::default())),
        (b"u=1\r\n", None),
        (b"u=1\x00", None),
        (b"u=1\x1f", None),
        (b"u=1\x7f", None),
        (b"\ni", None),
    ] {
        assert_eq!(ExtensiblePriority::parse(raw), exp);
    }
    let (mut sbuf, mut tiny) = ([0u8; 8], [0u8; 2]);
    let mut sink = SliceSink::new(&mut sbuf);
    th!(eq ExtensiblePriority { urgency: 1, incremental: true }.encode(&mut sink) => Ok(6); sink.as_slice() => b"u=1, i"; ExtensiblePriority { urgency: 1, incremental: false }.encode(&mut SliceSink::new(&mut tiny)) => Err(SinkOverflow););
    for (st, cl, m, exp) in [
        (200, Some(42), RequestMethod::Head, Some(0)),
        (100, None, RequestMethod::Other, Some(0)),
        (204, None, RequestMethod::Other, Some(0)),
        (304, Some(10), RequestMethod::Other, Some(0)),
        (200, Some(10), RequestMethod::Connect, None),
        (403, Some(10), RequestMethod::Connect, Some(10)),
        (200, Some(128), RequestMethod::Other, Some(128)),
        (200, None, RequestMethod::Other, None),
    ] {
        assert_eq!(expected_response_body_len(st, cl, m), exp);
    }
    let mut abuf = [0u8; 8];
    let mut asink = SliceSink::new(&mut abuf);
    asink.try_extend_from_slice(b"OK").unwrap();
    let res: Result<usize, SinkOverflow> = write_atomic(&mut asink, |s| {
        s.try_extend_from_slice(b"1234")?;
        s.try_extend_from_slice(b"56789")?;
        Ok(())
    });
    th!(eq res => Err(SinkOverflow); asink.as_slice() => b"OK"; write_atomic::<_, SinkOverflow, _>(&mut asink, |s| s.try_extend_from_slice(b"!!")) => Ok(2); asink.as_slice() => b"OK!!";);
    let cfg = SecureConfig::new();
    for (raw, ok) in [
        (b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(), true),
        (b"GET /bad HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", false),
        (b"GET /smug HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false),
        (b"GET /ctl HTTP/1.1\r\nHost: a\r\nX-Test: a\x00b\r\n\r\n", false),
    ] {
        assert_eq!(verify_http1_request_head(raw, &cfg).is_ok(), ok);
    }
}
#[test]
fn huffman_decode_into_slice_checked_flags_and_errors() {
    for &(plain, exp_val, exp_name) in &[
        (b"".as_slice(), true, false),
        (b"a", true, true),
        (b"content-type", true, true),
        (b"x-custom-header-0123456789", true, true),
        (b"X-Upper", true, false),
        (b"x_under", true, false),
        (b":path", true, false),
        (b"application/json; charset=utf-8", true, false),
        (b" leading-space", false, false),
        (b"trailing-space ", false, false),
        (b"slow-tilde~here", true, true),
    ] {
        let (mut enc_buf, mut dec) = ([0u8; 128], [0u8; 128]);
        let mut enc_sink = SliceSink::new(&mut enc_buf);
        huffman::huffman_encode_into(plain, &mut enc_sink).unwrap();
        let (n, flags) = huffman::huffman_decode_into_slice_checked(enc_sink.as_slice(), &mut dec).unwrap();
        assert_eq!((&dec[..n], (flags & 1) != 0, (flags & 2) != 0), (plain, exp_val, exp_name));
    }
    th!(eq huffman::huffman_decode_into_slice_checked(&[0xFF, 0xFF, 0xFF, 0xFF], &mut [0u8; 8]) => Err(huffman::HuffmanError::InvalidCode); huffman::huffman_decode_into_slice_checked(&[0x00], &mut [0u8; 0]) => Err(huffman::HuffmanError::OutputTooLarge););
}
#[test]
fn fused_huffman_flags_swar_pchar_priority_and_padded_arena() {
    use marbhttp_header_secure::binary_http::{
        huffman::{self, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR},
        path_valid, validate_request, verify_http1_request_head, write_http1_response, BinaryHttpError, ExtensiblePriority, ValidationProvenance,
    };
    for &(plain, exp_flags) in &[
        (b"content-type".as_slice(), HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_NAME | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_LOWER_TCHAR),
        (b"x_under", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_HAS_UNDERSCORE | HUFF_FLAG_LOWER_TCHAR),
        (b"X-Upper", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR),
        (b"a b", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_HAS_OWS),
        (b" lead", HUFF_FLAG_HAS_OWS),
        (b"trail ", HUFF_FLAG_HAS_OWS),
        (b"a\tb", HUFF_FLAG_HAS_OWS),
        (b"/v1/orders?limit=50&currency=USD", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR),
        (b"/v1/%20ok", HUFF_FLAG_CLEAN_VALUE),
        (b"/v1/[a]", HUFF_FLAG_CLEAN_VALUE),
        (b"a~b", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_NAME | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_LOWER_TCHAR),
        (b"a\x01b", 0),
    ] {
        let (mut enc_buf, mut dec) = ([0u8; 128], [0u8; 128]);
        let mut enc_sink = SliceSink::new(&mut enc_buf);
        huffman::huffman_encode_into(plain, &mut enc_sink).unwrap();
        let (n, flags) = huffman::huffman_decode_into_slice_checked(enc_sink.as_slice(), &mut dec).unwrap();
        assert_eq!((&dec[..n], flags), (plain, exp_flags), "fused flags mismatch for {plain:?}");
    }
    let (cfg, cfg_br) = (SecureConfig::new(), SecureConfig::new().with_allow_browser_target(true));
    for len in 1..=15usize {
        let mut p = [b'a'; 16];
        p[0] = b'/';
        assert!(path_valid(&p[..len], b"GET", &cfg).is_ok());
        if len >= 2 {
            for bad in *b"\x01 [" {
                p[len - 1] = bad;
                assert_eq!(path_valid(&p[..len], b"GET", &cfg), Err(BinaryHttpError::HeaderSecurity(MalformedRequestTarget)));
            }
            assert!(path_valid(&p[..len], b"GET", &cfg_br).is_ok());
        }
    }
    assert!(path_valid(b"/v1/items?x=1&y=2", b"GET", &cfg).is_ok() && path_valid(b"/a%2Fb", b"GET", &cfg).is_ok());
    for bad in [b"/a%2".as_slice(), b"/a%ZZb"] {
        assert_eq!(path_valid(bad, b"GET", &cfg), Err(BinaryHttpError::HeaderSecurity(MalformedRequestTarget)));
    }
    let build_req = |extra: &[(&[u8], &[u8])]| {
        let mut all: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/p")];
        all.extend_from_slice(extra);
        mk_pairs(&all)
    };
    for (extra, exp) in [
        (&[][..], Ok(None)),
        (&[(b"priority".as_slice(), b"u=1, i".as_slice())][..], Ok(Some(b"u=1, i".as_slice()))),
        (&[(b"priority".as_slice(), b"u=2".as_slice()), (b"priority", b"u=5")][..], Ok(Some(b"u=2".as_slice()))),
        (&[(b"priority".as_slice(), b"u=2\x00".as_slice())][..], Err(BinaryHttpError::InvalidHeaderValue)),
    ] {
        let (b, h) = build_req(extra);
        assert_eq!(validate_request::<true, false>(&h, &b, ValidationProvenance::default(), &cfg).map(|r| r.priority.map(|s| s.as_slice(&b))), exp);
    }
    #[cfg(feature = "alloc")]
    {
        use marbhttp_header_secure::binary_http::{DynamicArena, FieldBlock, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_VALUE};
        let mut arena: DynamicArena<u32> = DynamicArena::new(256);
        for i in 0..40u32 {
            arena.insert(format!("x-hdr-{i:02}").as_bytes(), format!("val-{i:02}-payload").as_bytes(), i, true);
            assert!(arena.padded_buffer().len() >= arena.buffer().len() + FIELD_BLOCK_INLINE_PAD);
        }
        let mut fb = FieldBlock::new();
        for rel in 0..arena.len() {
            let e = arena.get_newest_meta(rel).unwrap();
            fb.push_packed_pair_padded(arena.padded_buffer(), e.off as usize, (e.name_len + e.val_len) as usize, e.name_len as usize, PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
            assert_eq!(fb.get(rel), arena.get_newest(rel));
        }
        assert_eq!(fb.len(), arena.len());
    }
    let mut out = [0u8; 512];
    assert_eq!(encode_http1_request_head(b"GET", b"/", &[(b"Host", b"a.example"), (b"Host", b"b.example")], &cfg, &mut SliceSink::new(&mut out)), Err(Http1EncodeError::Security(DuplicateHost)));
    assert_eq!(encode_http1_request_head(b"GET", b"/", &[(b"Host", b"a.example"), (b"x_under", b"1")], &cfg, &mut SliceSink::new(&mut out)), Err(Http1EncodeError::Security(UnderscoreInHeaderName)));
    assert!(encode_http1_request_head(b"GET", b"/", &[(b"Host", b"a.example"), (b"x_under", b"1")], &cfg.with_strict_no_underscores(false), &mut SliceSink::new(&mut out)).is_ok());
    assert_eq!(encode_http1_response_head(200, &[(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")], &cfg, &mut SliceSink::new(&mut out)), Err(Http1EncodeError::Security(ContentLengthAndTransferEncoding)));
    th!(eq ExtensiblePriority::parse(b"x=\"a,u=0,i\"") => Some(ExtensiblePriority::DEFAULT); ExtensiblePriority::parse(b"x=\"a\\\",u=0,i\", u=1") => Some(ExtensiblePriority { urgency: 1, incremental: false }); ExtensiblePriority::parse(b"x=\"unclosed,u=0") => None; ExtensiblePriority::parse(b"x=\"dangling\\") => None;);
    for bad_status in [0u16, 99, 600, 999, 1000, u16::MAX] {
        assert_eq!(write_http1_response(bad_status, &[], &[], &mut SliceSink::new(&mut out)), Err(BinaryHttpError::InvalidPseudoHeader));
    }
    let verified = verify_http1_request_head(b"GET /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\nX-Custom-1: alpha\r\nX-Custom-2: beta\r\n\r\n", &cfg).unwrap();
    assert_eq!((verified.header_count, verified.content_length, verified.should_keep_alive()), (5, Some(42), true));
    for (raw, err) in [
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Bad: a\x01b\r\n\r\n".as_slice(), Parse(ParseError::Invalid)),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Bare: a\n\r\n", BareLineEnding),
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nNoColon\r\n\r\n", MalformedHeaderName),
    ] {
        assert_eq!(verify_http1_request_head(raw, &cfg), Err(err));
    }
    assert!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Obs: caf\xc3\xa9\r\n\r\n", &cfg).is_ok());
    let ((b4, h4), (b4_bad, h4_bad)) = (build_req(&[(b"etag", b"abcd"), (b"x-id", b"1234567")]), build_req(&[(b"ETag", b"abcd")]));
    assert!(validate_request::<false, true>(&h4, &b4, ValidationProvenance::default(), &cfg).is_ok());
    assert_eq!(validate_request::<false, true>(&h4_bad, &b4_bad, ValidationProvenance::default(), &cfg), Err(BinaryHttpError::InvalidHeaderName));
}
#[test]
fn uri_target_authority_and_query_suite() {
    use marbhttp_header_secure::uri::{parse_authority, parse_authority_bytes, parse_path_and_query, parse_target, parse_target_bytes, parse_target_with_browser, HostKind, QueryIter, TargetForm};
    assert!(core::mem::size_of::<Header>() == 16 && core::mem::size_of::<HeaderIndex>() <= 96);
    let (t1_buf, t1) = (b"/items/42?sort=asc&limit=10", parse_target_bytes(b"/items/42?sort=asc&limit=10").unwrap());
    assert_eq!(
        (t1.form(), t1.scheme_slice(t1_buf), t1.authority(), t1.host_slice(t1_buf), t1.port(), t1.path_slice(t1_buf), t1.query_slice(t1_buf)),
        (TargetForm::Origin, None, None, None, None, Some(b"/items/42".as_slice()), Some(b"sort=asc&limit=10".as_slice()))
    );
    assert_eq!(t1.query_pairs(t1_buf).collect::<Vec<_>>(), vec![(b"sort".as_slice(), b"asc".as_slice()), (b"limit", b"10")]);
    let (t_root, t_empty_q) = (parse_target_bytes(b"/").unwrap(), parse_target_bytes(b"/empty?").unwrap());
    assert_eq!((t_root.form(), t_root.path_slice(b"/"), t_root.query_slice(b"/"), t_root.query_pairs(b"/").next()), (TargetForm::Origin, Some(b"/".as_slice()), None, None));
    assert_eq!((t_empty_q.path_slice(b"/empty?"), t_empty_q.query_slice(b"/empty?"), t_empty_q.query_pairs(b"/empty?").next()), (Some(b"/empty".as_slice()), Some(b"".as_slice()), None));
    let br_buf = b"/search?q=a[0]";
    assert_eq!(parse_target_bytes(br_buf), Err(MalformedRequestTarget));
    let t_br = parse_target_with_browser(br_buf, sp(0, br_buf.len() as u32), true).unwrap();
    assert_eq!((t_br.form(), t_br.path_slice(br_buf), t_br.query_slice(br_buf)), (TargetForm::Origin, Some(b"/search".as_slice()), Some(b"q=a[0]".as_slice())));
    let (abs1, abs_v6, abs_np, abs_qo, abs_ep) = (b"https://api.example.com:8443/v1/users?active=true", b"HTTP://[2001:db8::1]:8080/ws?k=v", b"http://127.0.0.1", b"http://example.com?x=1", b"http://example.com:/x");
    let (ta1, ta_v6, ta_np, ta_qo, ta_ep) =
        (parse_target_bytes(abs1).unwrap(), parse_target_bytes(abs_v6).unwrap(), parse_target_bytes(abs_np).unwrap(), parse_target_bytes(abs_qo).unwrap(), parse_target_bytes(abs_ep).unwrap());
    assert_eq!(
        (ta1.form(), ta1.scheme_slice(abs1), ta1.host_slice(abs1), ta1.port(), ta1.authority().unwrap().kind(), ta1.path_slice(abs1), ta1.query_slice(abs1)),
        (TargetForm::Absolute, Some(b"https".as_slice()), Some(b"api.example.com".as_slice()), Some(8443), HostKind::RegName, Some(b"/v1/users".as_slice()), Some(b"active=true".as_slice()))
    );
    let a_v6 = ta_v6.authority().unwrap();
    assert_eq!(
        (ta_v6.form(), ta_v6.scheme_slice(abs_v6), a_v6.kind(), a_v6.host_slice(abs_v6), a_v6.host_unbracketed(abs_v6), a_v6.port(), ta_v6.path_slice(abs_v6), ta_v6.query_slice(abs_v6)),
        (TargetForm::Absolute, Some(b"HTTP".as_slice()), HostKind::Ipv6, b"[2001:db8::1]".as_slice(), b"2001:db8::1".as_slice(), Some(8080), Some(b"/ws".as_slice()), Some(b"k=v".as_slice()))
    );
    assert_eq!((ta_np.form(), ta_np.authority().unwrap().kind(), ta_np.host_slice(abs_np), ta_np.port(), ta_np.path_and_query()), (TargetForm::Absolute, HostKind::Ipv4, Some(b"127.0.0.1".as_slice()), None, None));
    assert_eq!(
        (ta_qo.path_slice(abs_qo), ta_qo.query_slice(abs_qo), ta_ep.host_slice(abs_ep), ta_ep.port(), ta_ep.path_slice(abs_ep)),
        (Some(b"".as_slice()), Some(b"x=1".as_slice()), Some(b"example.com".as_slice()), None, Some(b"/x".as_slice()))
    );
    for (raw, exp_kind, exp_host, exp_unb, exp_port) in [
        (b"example.com:443".as_slice(), HostKind::RegName, b"example.com".as_slice(), b"example.com".as_slice(), 443u16),
        (b"127.0.0.1:8080", HostKind::Ipv4, b"127.0.0.1", b"127.0.0.1", 8080),
        (b"[::1]:443", HostKind::Ipv6, b"[::1]", b"::1", 443),
        (b"[::ffff:192.0.2.1]:443", HostKind::Ipv6, b"[::ffff:192.0.2.1]", b"::ffff:192.0.2.1", 443),
    ] {
        let t = parse_target_bytes(raw).unwrap();
        let a = t.authority().unwrap();
        assert_eq!((t.form(), t.scheme_slice(raw), t.path_and_query(), a.kind(), a.host_slice(raw), a.host_unbracketed(raw), a.port()), (TargetForm::Authority, None, None, exp_kind, exp_host, exp_unb, Some(exp_port)));
    }
    let t_ast = parse_target_bytes(b"*").unwrap();
    assert_eq!((t_ast.form(), t_ast.scheme_slice(b"*"), t_ast.authority(), t_ast.path_and_query()), (TargetForm::Asterisk, None, None, None));
    for bad in
        [b"".as_slice(), b"//evil.com/x", b"/a#frag", b"/a%zz", b"http:///x", b"http://0177.0.0.1/", b"1bad://a.com/", b"example.com", b"example.com:", b"example.com:65536", b"example.com:443/p", b"example.com:443?q=1"]
    {
        assert_eq!(parse_target_bytes(bad), Err(MalformedRequestTarget));
    }
    th!(eq parse_target(b"GET /", sp(99, 1)) => Err(Parse(ParseError::Invalid)); parse_authority(b"Host", sp(99, 1)) => Err(Parse(ParseError::Invalid)); parse_path_and_query(b"/a?b=1", sp(0, 6)).unwrap().query_slice(b"/a?b=1") => Some(b"b=1".as_slice()); parse_path_and_query(b"", sp(0, 0)) => Err(MalformedRequestTarget); parse_path_and_query(b"/a#b", sp(0, 4)) => Err(MalformedRequestTarget););
    let ok_h = b"a a.b api.io localhost example.com dead.beef sub-1.Example.COM 123.example.com example.123.com a. example.com. example.com.:80 example.com.: a.com: example.com:0 example.com:65535 0.0.0.0 0.0.0.0:0 1.2.3.4:8080 10.0.0.1:00080 127.0.0.1 127.0.0.1: [::] [::1] [::1]: [::1]:443 [2001:db8::1] [::ffff:192.0.2.1]:443 foo_bar.example.com foo%20bar.example.com foo%2Fbar.com:8080";
    let bad_h = b". .. .example.com example..com : :80 example.com:65536 example.com:000080 example.com:abc 0 0177.0.0.1 127.0.0.1. 127.0.0.256 0x7f.0.0.1 127.1 [ ] [] [::1]x [::1]:65536 [::1%eth0] [1::2::3] example.com/path user@example.com foo%00.com";
    for h in toks(ok_h) {
        assert!(host_valid(h) && !parse_authority_bytes(h).unwrap().host_slice(h).is_empty());
    }
    for h in toks(bad_h) {
        assert!(!host_valid(h) && parse_authority_bytes(h) == Err(MalformedHost));
    }
    for (raw, h, unb, port, kind) in [
        (b"example.com.:".as_slice(), b"example.com.".as_slice(), b"example.com.".as_slice(), None, HostKind::RegName),
        (b"example.com.:80", b"example.com.", b"example.com.", Some(80), HostKind::RegName),
        (b"127.0.0.1:", b"127.0.0.1", b"127.0.0.1", None, HostKind::Ipv4),
        (b"[::1]:", b"[::1]", b"::1", None, HostKind::Ipv6),
    ] {
        let a = parse_authority_bytes(raw).unwrap();
        assert_eq!((a.host_slice(raw), a.host_unbracketed(raw), a.port(), a.kind()), (h, unb, port, kind));
    }
    for (raw, exp) in [
        (b"".as_slice(), &[][..]),
        (b"&", &[]),
        (b"&&&", &[]),
        (b"flag", &[(b"flag".as_slice(), b"".as_slice())]),
        (b"a=", &[(b"a", b"")]),
        (b"=val", &[(b"", b"val")]),
        (b"=", &[(b"", b"")]),
        (b"a=b=c", &[(b"a", b"b=c")]),
        (b"&a=1&&flag&b=&=v&", &[(b"a", b"1"), (b"flag", b""), (b"b", b""), (b"", b"v")]),
    ] {
        assert_eq!(QueryIter::new(raw).collect::<Vec<_>>(), exp);
    }
    let mut qi = QueryIter::new(b"x=1");
    th!(eq qi.next() => Some((b"x".as_slice(), b"1".as_slice())); qi.next() => None; qi.next() => None;);
    let raw = b"GET /api/v1?x=1 HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n";
    let meta = req(raw, &SecureConfig::default(), 1, false).unwrap();
    let ah = meta.parse_host(raw).unwrap().unwrap();
    let (ms, ps) = rline(raw);
    let outcome = SecureOutcome::_from_meta(raw.len(), ms, ps, 1, 1, meta);
    let ot = outcome.parse_target(raw).unwrap();
    assert_eq!(
        (ah.host_slice(raw), ah.port(), ah.kind(), ot.form(), ot.path_slice(raw), ot.query_slice(raw), outcome.parse_host(raw).unwrap().unwrap()),
        (b"api.example.com".as_slice(), Some(8443), HostKind::RegName, TargetForm::Origin, Some(b"/api/v1".as_slice()), Some(b"x=1".as_slice()), ah)
    );
}
#[test]
fn known_header_classifier_and_index_suite() {
    assert_eq!((KnownHeader::COUNT, KnownHeader::ALL.len()), (70, 70));
    let mut seen = [false; KnownHeader::COUNT];
    for &kh in &KnownHeader::ALL {
        assert!(!seen[kh.index()]);
        seen[kh.index()] = true;
        let lower = kh.as_bytes();
        let upper: Vec<u8> = lower.iter().map(u8::to_ascii_uppercase).collect();
        let mixed: Vec<u8> = lower.iter().enumerate().map(|(i, &b)| if i % 2 == 0 { b.to_ascii_uppercase() } else { b }).collect();
        assert_eq!((classify_known_header(lower), classify_known_header(&upper), classify_known_header(&mixed)), (Some(kh), Some(kh), Some(kh)));
        for pos in 0..lower.len() {
            let mut mutated = lower.to_vec();
            mutated[pos] = if lower[pos] == b'-' {
                b'\r'
            } else if lower[pos] == b'2' {
                0x12
            } else if lower[pos] == b'z' {
                b'y'
            } else {
                b'z'
            };
            assert_ne!(classify_known_header(&mutated), Some(kh));
        }
    }
    assert!(seen.iter().all(|&x| x));
    for bad in [
        b"".as_slice(),
        b"x",
        b"tx",
        b"agx",
        b"hosx",
        b"h\x0fst",
        b"rangx",
        b"accepX",
        b"upgradx",
        b"if\rmatch",
        b"forwardex",
        b"connectiox",
        b"retry\rafter",
        b"content\rtype",
        b"authorizatiox",
        b"content\rlength",
        b"http\x12-settings",
        b"accept\rencoding",
        b"content\rencoding",
        b"transfer\rencoding",
        b"proxy\rauthenticate",
        b"content\rdisposition",
        b"x-custom-very-long-header-name-over-32-bytes",
    ] {
        assert_eq!(classify_known_header(bad), None);
    }
    let (buf, hs) = mk_pairs(&[(b"Host", b"example.com"), (b"Cookie", b"a=1"), (b"X-Custom", b"foo"), (b"cookie", b"b=2"), (b"User-Agent", b"marb/1"), (b"COOKIE", b"c=3")]);
    let idx = HeaderIndex::from_headers(&buf, &hs);
    th!(eq
            (idx.contains(KnownHeader::Host), idx.has_multiple(KnownHeader::Host), idx.get(KnownHeader::Host, &buf, &hs)) => (true, false, Some(b"example.com".as_slice()));
            (idx.contains(KnownHeader::Cookie), idx.has_multiple(KnownHeader::Cookie), idx.get(KnownHeader::Cookie, &buf, &hs)) => (true, true, Some(b"a=1".as_slice()));
            (idx.contains(KnownHeader::Authorization), idx.has_multiple(KnownHeader::Authorization), idx.get(KnownHeader::Authorization, &buf, &hs)) => (false, false, None);
            idx.get(KnownHeader::UserAgent, &buf, &hs) => Some(b"marb/1".as_slice()); idx.get_all(KnownHeader::Host, &buf, &hs).collect::<Vec<_>>() => vec![b"example.com".as_slice()];
            idx.get_all(KnownHeader::Cookie, &buf, &hs).collect::<Vec<_>>() => vec![b"a=1".as_slice(), b"b=2", b"c=3"]; idx.get_all(KnownHeader::Authorization, &buf, &hs).next() => None;);
    let mut pairs: Vec<(&[u8], &[u8])> = vec![(b"Accept", b"text/html")];
    pairs.resize(256, (b"X-Pad", b"0"));
    pairs.extend_from_slice(&[(b"Accept", b"application/json"), (b"Referer", b"https://first.example"), (b"Range", b"bytes=0-10"), (b"Referer", b"https://second.example")]);
    let (big_buf, big_hs) = mk_pairs(&pairs);
    let big_idx = HeaderIndex::from_headers(&big_buf, &big_hs);
    for (kh, mult, first, all) in [
        (KnownHeader::Accept, true, b"text/html".as_slice(), &[b"text/html".as_slice(), b"application/json"][..]),
        (KnownHeader::Referer, true, b"https://first.example", &[b"https://first.example", b"https://second.example"]),
        (KnownHeader::Range, false, b"bytes=0-10", &[b"bytes=0-10"]),
    ] {
        th!(eq (big_idx.contains(kh), big_idx.has_multiple(kh), big_idx.get(kh, &big_buf, &big_hs)) => (true, mult, Some(first)); big_idx.get_all(kh, &big_buf, &big_hs).collect::<Vec<_>>() => all;);
    }
}
#[test]
fn leading_zero_default_port_authority_matching() {
    let cfg = SecureConfig::default();
    for ok in [
        b"GET http://example.com:080/ HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
        b"GET http://example.com:0080/ HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
        b"GET http://example.com/ HTTP/1.1\r\nHost: example.com:080\r\n\r\n",
        b"GET https://example.com:0443/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET https://example.com/ HTTP/1.1\r\nHost: example.com:00443\r\n\r\n",
        b"GET http://[::1]:080/ HTTP/1.1\r\nHost: [::1]\r\n\r\n",
        b"GET http://example.com:08080/ HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
    ] {
        assert!(req(ok, &cfg, 1, false).is_ok());
    }
    for bad in [
        b"GET http://example.com:0443/ HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
        b"GET https://example.com:080/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://example.com:08080/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ] {
        assert_eq!(req(bad, &cfg, 1, false), Err(HostAuthorityMismatch));
    }
}
#[cfg(feature = "alloc")]
#[test]
fn intmap_intset_crud_growth_deletion_and_dos_resistance() {
    use marbhttp_header_secure::binary_http::{IntMap, IntSet};
    let (mut m, mut m2, mut m3) = (IntMap::<u32>::new(), IntMap::with_seed(0), IntMap::with_seed(42));
    assert!(m.is_empty() && m.capacity() == 0 && m.get(0).is_none() && m.insert(u64::MAX, 99).is_none());
    assert_eq!((m.len(), m.capacity(), m.get(u64::MAX).copied(), m.get(0).copied(), m.insert(u64::MAX, 100)), (1, 0, Some(99), None, Some(99)));
    *m.get_mut(u64::MAX).unwrap() += 1;
    assert_eq!((m.get(u64::MAX).copied(), *m.get_or_insert_with(u64::MAX, || 0), m.remove(u64::MAX), m.is_empty(), m.contains_key(u64::MAX)), (Some(101), 101, Some(101), true, false));
    for k in 0..12u64 {
        assert_eq!(m2.insert(k, k as u32), None);
    }
    assert_eq!((m2.len(), m2.capacity()), (12, 16));
    for k in 0..12u64 {
        assert_eq!((m2.insert(k, (k as u32) + 10), *m2.get_or_insert_with(k, || 999)), (Some(k as u32), (k as u32) + 10));
    }
    assert_eq!((m2.capacity(), m2.insert(12, 120), m2.capacity()), (16, None, 32));
    for k in 13..24u64 {
        assert_eq!(m2.insert(k, k as u32), None);
    }
    assert_eq!((m2.len(), m2.capacity()), (24, 32));
    for k in 0..24u64 {
        assert!(m2.insert(k, (k as u32) + 100).is_some());
    }
    assert_eq!(m2.capacity(), 32);
    for k in 0..64u64 {
        assert_eq!(m3.insert(k, k * 2), None);
    }
    assert_eq!(m3.insert(u64::MAX, 7), None);
    for k in (0..64u64).step_by(2) {
        assert_eq!(m3.remove(k), Some(k * 2));
    }
    assert_eq!(m3.len(), 33);
    for k in 0..64u64 {
        assert_eq!(m3.get(k).copied(), if k % 2 == 1 { Some(k * 2) } else { None });
    }
    let mut visited = 0usize;
    m3.for_each_mut(|_, v| {
        *v += 1;
        visited += 1;
    });
    assert_eq!((visited, m3.get(u64::MAX).copied(), m3.try_for_each_mut::<u8>(|k, _| if k == 1 { Err(1) } else { Ok(()) })), (33, Some(8), Err(1)));
    for k in (1..64usize).step_by(2).rev() {
        let k = k as u64;
        assert_eq!(m3.remove(k), Some(k * 2 + 1));
    }
    assert_eq!((m3.remove(u64::MAX), m3.is_empty(), m3.insert(123, 456)), (Some(8), true, None));
    m3.clear();
    assert!(m3.is_empty() && m3.get(123).is_none());
    let mut s = IntSet::with_seed(7);
    assert!(s.is_empty());
    for k in [0u64, 1, 42, u64::MAX] {
        assert!(s.insert(k) && !s.insert(k) && s.contains(k));
    }
    assert_eq!(s.len(), 4);
    for k in [u64::MAX, 42, 0, 1] {
        assert!(s.remove(k) && !s.remove(k) && !s.contains(k));
    }
    assert!(s.is_empty());
    let (mut a, mut b, mut ord_a, mut ord_b) = (IntMap::new(), IntMap::new(), Vec::new(), Vec::new());
    for k in 0..32u64 {
        a.insert(k, k);
        b.insert(k, k);
    }
    a.for_each_mut(|k, _| ord_a.push(k));
    b.for_each_mut(|k, _| ord_b.push(k));
    assert_ne!(ord_a, ord_b);
    const N: u64 = if cfg!(debug_assertions) { 512 } else { 4096 };
    for key_fn in [|i: u64| i, |i: u64| i.wrapping_mul(64), |i: u64| i.wrapping_mul(4096), |i: u64| i.wrapping_shl(32), |i: u64| (i << 32).wrapping_mul(0xf1de_83e1_9937_733d)] {
        let mut map = IntMap::new();
        for i in 0..N {
            assert_eq!(map.insert(key_fn(i), i as u32), None);
        }
        assert_eq!(map.len(), N as usize);
        for i in 0..N {
            assert_eq!(map.get(key_fn(i)), Some(&(i as u32)));
        }
        for i in (0..N).step_by(2) {
            assert_eq!(map.remove(key_fn(i)), Some(i as u32));
        }
        assert_eq!(map.len(), (N / 2) as usize);
        for i in (1..N).step_by(2) {
            assert_eq!(map.get(key_fn(i)), Some(&(i as u32)));
        }
    }
}
#[test]
fn binary_http_response_trailers_and_http1_writer_validation() {
    use binary_http::{validate_request, write_http1_request, write_http1_response, BinaryHttpError as BHE};
    let (cfg, mut out_arr) = (SecureConfig::default(), [0u8; 256]);
    for bad_status in [b"101".as_slice(), b"099", b"600", b"20", b"2000", b"20a", b""] {
        assert_eq!(vresp(&[(b":status", bad_status)], &cfg), Err(BHE::InvalidPseudoHeader));
    }
    for bad in [&[(b":status".as_slice(), b"200".as_slice()), (b":status", b"200")][..], &[(b"x-a", b"1"), (b":status", b"200")], &[(b"x-a", b"1")]] {
        assert_eq!(vresp(bad, &cfg), Err(BHE::InvalidPseudoHeader));
    }
    for st in [b"100".as_slice(), b"103", b"204"] {
        assert_eq!(vresp(&[(b":status", st), (b"content-length", b"0")], &cfg), Err(BHE::HeaderSecurity(UnexpectedBody)));
    }
    for (k, v) in [(b"connection".as_slice(), b"keep-alive".as_slice()), (b"transfer-encoding", b"chunked"), (b"keep-alive", b"timeout=5"), (b"proxy-connection", b"keep-alive"), (b"upgrade", b"h2c"), (b"te", b"gzip")] {
        assert_eq!(vresp(&[(b":status", b"200"), (k, v)], &cfg), Err(BHE::ForbiddenHeader));
    }
    for (k, v, exp) in
        [(b"te".as_slice(), b"trailers".as_slice(), BHE::ForbiddenHeader), (b"host", b"example.com", BHE::ForbiddenHeader), (b"content-length", b"0", BHE::ForbiddenHeader), (b":status", b"200", BHE::InvalidPseudoHeader)]
    {
        assert_eq!(vtrail(&[(k, v)], &cfg), Err(exp));
    }
    assert_eq!(write_http1_response(101, &[], &[], &mut SliceSink::new(&mut out_arr)), Err(BHE::InvalidPseudoHeader));
    assert_eq!(write_http1_response(200, &[hdr(99, 4, 0, 1)], b"abc", &mut SliceSink::new(&mut out_arr)), Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))));
    for (k, v, exp) in [
        (b":pseudo".as_slice(), b"1".as_slice(), BHE::InvalidPseudoHeader),
        (b"X-Upper", b"1", BHE::InvalidHeaderName),
        (b"", b"1", BHE::InvalidHeaderName),
        (b"connection", b"close", BHE::ForbiddenHeader),
        (b"transfer-encoding", b"chunked", BHE::ForbiddenHeader),
        (b"x-crlf", b"a\r\nb", BHE::InvalidHeaderValue),
        (b"x-ows", b" val", BHE::InvalidHeaderValue),
        (b"x-ows2", b"val\t", BHE::InvalidHeaderValue),
    ] {
        let (b, h) = mk_pairs(&[(k, v)]);
        assert_eq!(write_http1_response(200, &h, &b, &mut SliceSink::new(&mut out_arr)), Err(exp));
    }
    let (nb, nh) = mk_pairs(&[(b":method", b"GET"), (b":path", b"/")]);
    assert_eq!(write_http1_request(nh[0].value, None, Some(nh[1].value), None, &[], &nb, &mut SliceSink::new(&mut out_arr)), Err(BHE::HeaderSecurity(MissingHost)));
    for (m, p, a, exp) in [(b"GE T".as_slice(), b"/".as_slice(), b"a.com".as_slice(), MalformedMethod), (b"GET", b"/a\r\nb", b"a.com", MalformedRequestTarget), (b"GET", b"/", b"bad host", MalformedHost)] {
        let (b, h) = mk_pairs(&[(b":method", m), (b":path", p), (b":authority", a)]);
        assert_eq!(write_http1_request(h[0].value, Some(h[2].value), Some(h[1].value), None, &[], &b, &mut SliceSink::new(&mut out_arr)), Err(BHE::HeaderSecurity(exp)));
    }
    let (okb, okh) = mk_pairs(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"ex.com"), (b":path", b"/p"), (b"x-a", b"1")]);
    let ok_head = validate_request::<false, true>(&okh, &okb, (0, 0), &cfg).unwrap();
    let (mut nc_ok, mut nc_small) = (NoClaimSink { buf: Vec::new(), cap: 256 }, NoClaimSink { buf: b"pre".to_vec(), cap: 12 });
    write_http1_request(ok_head.method, ok_head.authority, ok_head.path, ok_head.host, &okh[ok_head.regular_start..], &okb, &mut nc_ok).unwrap();
    assert_eq!(
        (nc_ok.buf.as_slice(), write_http1_request(ok_head.method, ok_head.authority, ok_head.path, ok_head.host, &okh[ok_head.regular_start..], &okb, &mut nc_small), nc_small.buf.as_slice()),
        (b"GET /p HTTP/1.1\r\nhost: ex.com\r\nx-a: 1\r\n\r\n".as_slice(), Err(BHE::BufferTooSmall), b"pre".as_slice())
    );
}
#[test]
fn host_valid_swar_and_huffman_prefixed_string_round_trip() {
    use binary_http::{encode_string_prefixed, huffman};
    for sl in 17..=32usize {
        let (mut valid, mut num_tld) = (vec![b'a'; sl], vec![b'a'; sl]);
        (valid[4], valid[sl - 4], num_tld[sl - 4]) = (b'.', b'.', b'.');
        num_tld[sl - 3..].fill(b'1');
        assert!(host_valid(&valid) && !host_valid(&num_tld));
        for pos in 1..sl - 2 {
            let mut dd = vec![b'a'; sl];
            (dd[pos], dd[pos + 1]) = (b'.', b'.');
            assert!(!host_valid(&dd));
        }
    }
    for long_len in [33usize, 48, 64, 80] {
        let mut h = vec![b'a'; long_len];
        for p in (10..long_len - 4).step_by(13) {
            h[p] = b'.';
        }
        let mut bad = h.clone();
        (bad[15], bad[16]) = (b'.', b'.');
        assert!(host_valid(&h) && !host_valid(&bad));
    }
    assert!(host_valid(b"127.0.0.1") && host_valid(b"127.0.0.1:8080") && host_valid(b"www.kittyhell.com:443"));
    for len in [0usize, 1, 3, 7, 8, 15, 16, 31, 32, 64, 128, 129, 256, 512, 513, 600] {
        let (src, mut enc_buf): (Vec<u8>, [u8; 700]) = ((0..len).map(|i| b'a' + (i % 26) as u8).collect(), [0u8; 700]);
        let mut enc_sink = SliceSink::new(&mut enc_buf);
        encode_string_prefixed(&src, 7, 0x80, 0, true, &mut enc_sink).unwrap();
        let enc = enc_sink.as_slice();
        assert!(!enc.is_empty());
        #[cfg(feature = "alloc")]
        {
            let mut dec = Vec::new();
            assert_eq!((binary_http::decode_string_prefixed(enc, 7, 0x80, &mut dec, 1024).unwrap(), dec.as_slice()), (enc.len(), src.as_slice()));
        }
    }
    let (mixed, mut menc_buf) = (b"hello\x00world\t\x7f\x80\xff!@#$%^&*()_+-=0123456789abcdefghijklmnopqrstuvwxyz", [0u8; 256]);
    let mut menc_sink = SliceSink::new(&mut menc_buf);
    huffman::huffman_encode_into(mixed, &mut menc_sink).unwrap();
    let (menc, mut mdec) = (menc_sink.as_slice(), vec![0u8; mixed.len() + 8]);
    let n = huffman::huffman_decode_into_slice(menc, &mut mdec).unwrap();
    assert_eq!(&mdec[..n], mixed.as_slice());
    assert_eq!(huffman::huffman_decode_into_slice(menc, &mut mdec[..mixed.len() - 1]), Err(huffman::HuffmanError::OutputTooLarge));
}
#[test]
fn dynamic_arena_padded_buffer_framing_and_strict_predicates() {
    use binary_http::{encode_string_prefixed, huffman, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar};
    let cfg = SecureConfig::default();
    #[cfg(feature = "alloc")]
    {
        let (mixed, mut menc_buf) = (b"hello\x00world\t\x7f\x80\xff!@#$%^&*()_+-=0123456789abcdefghijklmnopqrstuvwxyz", [0u8; 256]);
        let mut menc_sink = SliceSink::new(&mut menc_buf);
        huffman::huffman_encode_into(mixed, &mut menc_sink).unwrap();
        let menc = menc_sink.as_slice();
        let (mut chunk_dec, mut arena) = (Vec::new(), binary_http::DynamicArena::<u32>::new(160));
        huffman::huffman_decode(menc, &mut chunk_dec, mixed.len()).unwrap();
        assert_eq!((chunk_dec.as_slice(), arena.padded_buffer()), (mixed.as_slice(), &[0u8; binary_http::FIELD_BLOCK_INLINE_PAD][..]));
        let id_empty = arena.insert(b"", b"", 0, true).unwrap();
        assert_eq!(
            (id_empty, arena.len(), arena.size(), arena.buffer().len(), arena.get_newest(0), arena.padded_buffer()),
            (0, 1, binary_http::DYNAMIC_ENTRY_OVERHEAD, 0, Some((b"".as_slice(), b"".as_slice())), &[0u8; binary_http::FIELD_BLOCK_INLINE_PAD][..])
        );
        arena.clear();
        assert!(arena.is_empty() && arena.padded_buffer() == [0u8; binary_http::FIELD_BLOCK_INLINE_PAD]);
        assert_eq!((arena.insert(b"content-type", b"application/json", 1, true).unwrap(), arena.padded_buffer().len()), (1, arena.buffer().len() + binary_http::FIELD_BLOCK_INLINE_PAD));
        let (id1, id2) = (arena.insert_from_self(0, Some(b"text/plain"), 2).unwrap(), arena.insert_from_self(0, None, 3).unwrap());
        assert_eq!((arena.get_absolute(id1), arena.get_absolute(id2)), (Some((b"content-type".as_slice(), b"text/plain".as_slice())), Some((b"content-type".as_slice(), b"text/plain".as_slice()))));
        for i in 0..40u32 {
            arena.insert(b"x-hdr", format!("val-{i:04}").as_bytes(), i, true).unwrap();
            assert_eq!(arena.padded_buffer().len(), arena.buffer().len() + binary_http::FIELD_BLOCK_INLINE_PAD);
        }
        arena.clear();
        assert!(arena.is_empty() && arena.padded_buffer() == [0u8; binary_http::FIELD_BLOCK_INLINE_PAD]);
        let id_after = arena.insert(b"host", b"example.com", 9, true).unwrap();
        assert_eq!(arena.get_absolute(id_after), Some((b"host".as_slice(), b"example.com".as_slice())));
        assert!(arena.insert(b"too-big", &[b'x'; 200], 0, true).is_none() && arena.is_empty() && arena.padded_buffer() == [0u8; binary_http::FIELD_BLOCK_INLINE_PAD]);
    }
    let raw = b"GET /index.html HTTP/1.1\r\nHost: www.kittyhell.com\r\nConnection: keep-alive\r\nUpgrade-Insecure-Requests: 1\r\nAccept-Encoding: gzip, deflate\r\n\r\n";
    let hs = [hdr(26, 4, 32, 17), hdr(51, 10, 63, 10), hdr(75, 25, 102, 1), hdr(105, 15, 122, 13)];
    let meta = validate_preparsed_request_headers(raw, &hs, &cfg, Some(sp(4, 11)), 1, Some(sp(0, 3))).unwrap();
    let (mut fr, mut fr_oob) = (FramingState::new(&cfg), FramingState::new(&cfg));
    for &h in &hs {
        fr.header_no_underscores(raw, h.name, h.value, 1, true);
    }
    fr_oob.header_no_underscores(raw, sp(9999, 4), sp(0, 1), 1, true);
    assert_eq!(
        (meta.host.map(|s| s.as_slice(raw)), meta.should_keep_alive_request(1), fr.finish(raw, Some(sp(0, 3)), Some(sp(4, 11)), 1, None).unwrap().host, fr_oob.error()),
        (Some(b"www.kittyhell.com".as_slice()), true, meta.host, Some(Parse(ParseError::Invalid)))
    );
    assert!(
        !is_valid_strict_header_name(b"")
            && is_valid_strict_header_value(b"")
            && is_valid_strict_pchar(b"")
            && is_valid_strict_header_name(b"x-v2!#$%&'*+.^`|~")
            && !is_valid_strict_pchar(b"/a%20b")
            && is_valid_strict_pchar(b"/v1/items?a=1&b=2")
    );
    for len in 1..=40usize {
        let (n, v) = (vec![b'a'; len], vec![b'x'; len]);
        assert!(is_valid_strict_header_name(&n) && is_valid_strict_header_value(&v) && is_valid_strict_pchar(&v));
        let (mut up, mut us, mut ctl, mut sp_l, mut sp_r) = (n.clone(), n.clone(), v.clone(), v.clone(), v.clone());
        (up[len / 2], us[len - 1], ctl[len / 2], sp_l[0], sp_r[len - 1]) = (b'Z', b'_', 0x7f, b' ', b'\t');
        assert!(!is_valid_strict_header_name(&up) && !is_valid_strict_header_name(&us) && !is_valid_strict_header_value(&ctl) && !is_valid_strict_header_value(&sp_l) && !is_valid_strict_header_value(&sp_r));
    }
    let (h140, h600, incomp) = (b"a".repeat(140), b"https://api.example.com/v1/items?page=1&limit=100&token=0123456789abcdef".repeat(9), vec![0x00u8; 200]);
    for src in [h140.as_slice(), h600.as_slice(), incomp.as_slice()] {
        let mut ref_buf = vec![0u8; src.len() + 16];
        let mut ref_sink = SliceSink::new(&mut ref_buf);
        let hlen = huffman::huffman_encoded_len(src);
        if hlen < src.len() {
            prefixed_int::encode_into(hlen as u64, 7, 0x80, &mut ref_sink).unwrap();
            huffman::huffman_encode_into(src, &mut ref_sink).unwrap();
        } else {
            prefixed_int::encode_into(src.len() as u64, 7, 0x00, &mut ref_sink).unwrap();
            ref_sink.try_extend_from_slice(src).unwrap();
        }
        let expected = ref_sink.as_slice();
        let (mut gen_buf, mut tight_buf) = (vec![0u8; src.len() + 16], vec![0u8; expected.len()]);
        let (mut gen_sink, mut tight_sink, mut nc, mut nc_ov) =
            (SliceSink::new(&mut gen_buf), SliceSink::new(&mut tight_buf), NoClaimSink { buf: Vec::new(), cap: expected.len() }, NoClaimSink { buf: b"pre".to_vec(), cap: 3 + expected.len() - 1 });
        encode_string_prefixed(src, 7, 0x80, 0x00, true, &mut gen_sink).unwrap();
        encode_string_prefixed(src, 7, 0x80, 0x00, true, &mut tight_sink).unwrap();
        encode_string_prefixed(src, 7, 0x80, 0x00, true, &mut nc).unwrap();
        assert_eq!(
            (gen_sink.as_slice(), tight_sink.as_slice(), nc.buf.as_slice(), encode_string_prefixed(src, 7, 0x80, 0x00, true, &mut nc_ov), nc_ov.buf.as_slice()),
            (expected, expected, expected, Err(SinkOverflow), b"pre".as_slice())
        );
    }
}
#[test]
fn known_header_display_and_extensible_priority_round_trip() {
    for kh in KnownHeader::ALL {
        let (s, b): (&str, &[u8]) = (kh.as_ref(), kh.as_ref());
        assert_eq!((format!("{kh}"), s, b), (kh.as_str().into(), kh.as_str(), kh.as_bytes()));
    }
    assert_eq!((format!("{}", KnownHeader::ContentType), AsRef::<str>::as_ref(&KnownHeader::Host), AsRef::<[u8]>::as_ref(&KnownHeader::Te)), ("content-type".into(), "host", b"te".as_slice()));
    let _: fn(ExtensiblePriority) -> binary_http::ExtensiblePriority = |p| p;
    assert_eq!(
        (ExtensiblePriority::default(), ExtensiblePriority::DEFAULT.urgency, ExtensiblePriority::DEFAULT.incremental, ExtensiblePriority::new(99, true)),
        (ExtensiblePriority::DEFAULT, 3, false, ExtensiblePriority { urgency: 7, incremental: true })
    );
    for (raw, exp) in [
        (b"".as_slice(), Some((3, false))),
        (b"u=0, i", Some((0, true))),
        (b"u=7, i=?1", Some((7, true))),
        (b"u=2, i=?0", Some((2, false))),
        (b"u=1;foo=bar, x=99, i", Some((1, true))),
        (b"u=8, i", Some((3, true))),
        (b"u=-1", Some((3, false))),
        (b"u=1, u=5", Some((5, false))),
        (b"x=\"a,u=0,i\", u=4", Some((4, false))),
        (b"x=\"a\\\",u=0,i\", \ti", Some((3, true))),
        (b"u=1\r\n", None),
        (b"u=1\x00", None),
        (b"u=1\x7f", None),
        (b"x=\"unclosed", None),
        (b"x=\"bad\\\x01\"", None),
    ] {
        let expected = exp.map(|(u, i)| ExtensiblePriority { urgency: u, incremental: i });
        assert_eq!((ExtensiblePriority::parse(raw), ExtensiblePriority::try_parse(raw), ExtensiblePriority::parse_or_default(raw)), (expected, expected, expected.unwrap_or_default()));
    }
    for u in 0..=7u8 {
        for inc in [false, true] {
            let (p, mut buf) = (ExtensiblePriority::new(u, inc), [0u8; 6]);
            let mut sink = SliceSink::new(&mut buf);
            let n = p.encode(&mut sink).unwrap();
            assert_eq!((ExtensiblePriority::try_parse(sink.as_slice()), ExtensiblePriority::parse(sink.as_slice())), (Some(p), Some(p)));
            if n > 0 {
                let mut ov_buf = [0u8; 8];
                let mut ov = SliceSink::new(&mut ov_buf[..2 + n - 1]);
                ov.try_extend_from_slice(b"ok").unwrap();
                assert_eq!((p.encode(&mut ov), ov.as_slice()), (Err(SinkOverflow), b"ok".as_slice()));
            }
        }
    }
    let mut clamp_buf = [0u8; 6];
    let mut clamp_sink = SliceSink::new(&mut clamp_buf);
    assert_eq!((ExtensiblePriority { urgency: 12, incremental: false }.encode(&mut clamp_sink), clamp_sink.as_slice()), (Ok(3), b"u=7".as_slice()));
}
#[test]
fn http1_encode_error_display_source_and_overflow() {
    let mut tiny = [0u8; 4];
    let (e_sec, e_ov) = (Http1EncodeError::from(SecureError::MissingHost), Http1EncodeError::from(SinkOverflow));
    let tag = |e: Http1EncodeError| match e {
        Http1EncodeError::Security(_) => 1u8,
        Http1EncodeError::BufferTooSmall => 2,
        _ => 0,
    };
    assert!(
        matches!(e_sec, Http1EncodeError::Security(SecureError::MissingHost))
            && matches!(e_ov, Http1EncodeError::BufferTooSmall)
            && !format!("{e_sec}").is_empty()
            && !format!("{e_ov}").is_empty()
            && core::error::Error::source(&e_sec).is_some()
            && core::error::Error::source(&e_ov).is_none()
    );
    assert_eq!(
        (
            tag(e_sec),
            tag(e_ov),
            encode_http1_request_head(b"GET", b"/", &[(b"Host", b"ex.com")], &SecureConfig::new(), &mut SliceSink::new(&mut tiny)),
            encode_http1_response_head(200, &[], &SecureConfig::new(), &mut SliceSink::new(&mut tiny))
        ),
        (1, 2, Err(Http1EncodeError::BufferTooSmall), Err(Http1EncodeError::BufferTooSmall))
    );
}
#[test]
fn security_case_insensitive_trusted_host_port_len_and_sink_regressions() {
    let cfg = SecureConfig::default();
    let check_both = |raw: &[u8]| {
        let ((m, p), hs) = (rline(raw), split(raw, true));
        let (r_t, r_s) = (validate_preparsed_request_headers(raw, &hs, &cfg, Some(p), 1, Some(m)), validate_request_headers_strict(raw, &hs, &cfg, Some(p), 1, Some(m)));
        assert_eq!(r_t, r_s, "trusted vs strict mismatch on {:?}", core::str::from_utf8(raw));
        r_t
    };
    for name in ["Host", "HOST", "hOsT", "HoSt", "host"] {
        let raw = format!("GET / HTTP/1.1\r\n{name}: example.com\r\n\r\n");
        assert_eq!(check_both(raw.as_bytes()).unwrap().host.unwrap().get(raw.as_bytes()), Some(b"example.com".as_slice()));
    }
    for (raw, exp) in [
        (b"GET / HTTP/1.1\r\nHost: a.com\r\nhOsT: b.com\r\n\r\n".as_slice(), DuplicateHost),
        (b"GET / HTTP/1.1\r\nHOST: a.com\r\nhost: a.com\r\n\r\n", DuplicateHost),
        (b"GET / HTTP/1.1\r\nhOsT: bad host\r\n\r\n", MalformedHost),
        (b"GET / HTTP/1.1\r\nHost: example.com\r\ncOnNeCtIoN: host\r\n\r\n", ConnectionListsFramingHeader),
        (b"POST / HTTP/1.1\r\nHost: example.com\r\ncOnTeNt-LeNgTh: 5\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n", ContentLengthAndTransferEncoding),
        (b"GET / HTTP/1.1\r\nHost: example.com\r\nContent_Length: 5\r\n\r\n", UnderscoreInHeaderName),
        (b"GET / HTTP/1.1\r\nHost: example.com\r\nX_Custom: 1\r\n\r\n", UnderscoreInHeaderName),
        (b"GET / HTTP/1.1\r\nX-Long-Header-Name-123: ok\r\nHost: a.com\r\nhOsT: b.com\r\n\r\n", DuplicateHost),
        (b"GET / HTTP/1.1\r\nX-Long-Header-Name-123: ok\r\nhOsT: bad host\r\n\r\n", MalformedHost),
        (b"GET / HTTP/1.1\r\nX-Long-Header-Name-123: ok\r\nHOST: example.com\r\ncOnNeCtIoN: host\r\n\r\n", ConnectionListsFramingHeader),
    ] {
        assert_eq!(check_both(raw), Err(exp));
    }
    assert!(
        check_both(b"GET / HTTP/1.1\r\nhOsT: example.com\r\ncOnNeCtIoN: keep-alive\r\n\r\n").unwrap().connection.has_keep_alive()
            && check_both(b"GET / HTTP/1.1\r\nHOST: example.com\r\nCONNECTION: close\r\n\r\n").unwrap().connection.has_close()
            && check_both(b"POST / HTTP/1.1\r\nHost: example.com\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n").unwrap().is_chunked
    );
    assert_eq!(check_both(b"POST / HTTP/1.1\r\nHost: example.com\r\ncOnTeNt-LeNgTh: 12\r\n\r\n").unwrap().content_length, Some(12));
    let meta_h2c = check_both(b"GET / HTTP/1.1\r\nHost: example.com\r\ncOnNeCtIoN: Upgrade, HTTP2-Settings\r\nuPgRaDe: h2c\r\nhTtP2-sEtTiNgS: AAMAAABkAAQAAP__\r\n\r\n").unwrap();
    assert!(meta_h2c.h2c_upgrade && meta_h2c.upgrade.is_some() && check_both(b"POST / HTTP/1.1\r\nHost: example.com\r\neXpEcT: 100-continue\r\n\r\n").unwrap().expect_100_continue);
    let cfg_relaxed_crlf = cfg.with_strict_crlf(false);
    for name in ["Host", "HOST", "hOsT", "HoSt", "host"] {
        let raw = format!("GET / HTTP/1.1\r\nX-Long-Header-Name-123: ok\r\n{name}: example.com\r\ncOnNeCtIoN: keep-alive\r\n\r\n");
        let (meta, (m, p), hs) = (check_both(raw.as_bytes()).unwrap(), rline(raw.as_bytes()), split(raw.as_bytes(), true));
        let (r_t, r_s) = (validate_preparsed_request_headers(raw.as_bytes(), &hs, &cfg_relaxed_crlf, Some(p), 1, Some(m)), validate_request_headers_strict(raw.as_bytes(), &hs, &cfg_relaxed_crlf, Some(p), 1, Some(m)));
        assert_eq!(
            (meta.host.unwrap().get(raw.as_bytes()), meta.connection.has_keep_alive(), r_t, r_s.unwrap().host.unwrap().get(raw.as_bytes())),
            (Some(b"example.com".as_slice()), true, r_s, Some(b"example.com".as_slice()))
        );
    }
    let mk_host = |len: usize| {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let rem = len - out.len();
            out.extend(core::iter::repeat_n(b'a', if rem <= 63 { rem } else { 62.min(rem - 2) }));
            if out.len() < len {
                out.push(b'.');
            }
        }
        assert_eq!(out.len(), len);
        out
    };
    for (hlen, port, expect_ok, expect_port) in [
        (253usize, ":65535", true, Some(65535u16)),
        (255, ":65535", true, Some(65535)),
        (255, ":", true, None),
        (255, "", true, None),
        (255, ":65536", false, None),
        (256, "", false, None),
        (256, ":80", false, None),
        (256, ":", false, None),
    ] {
        let mut v = mk_host(hlen);
        v.extend_from_slice(port.as_bytes());
        let pa = uri::parse_authority_bytes(&v);
        assert_eq!((host_valid(&v), pa.is_ok()), (expect_ok, expect_ok), "host/auth failed for hlen={hlen} port={port:?}");
        if let Ok(a) = pa {
            assert_eq!((a.host_slice(&v).len(), a.port()), (hlen, expect_port));
        }
    }
    let (mut h253_dot, mut h253_pct, mut auth_target) = (mk_host(253), mk_host(253), mk_host(253));
    h253_dot.extend_from_slice(b".:65535");
    h253_pct[..3].copy_from_slice(b"%2d");
    h253_pct.extend_from_slice(b":65535");
    auth_target.extend_from_slice(b":65535");
    let abs_target = [b"http://".as_slice(), &auth_target, b"/ok"].concat();
    let (pa, pb) = (uri::parse_target_bytes(&auth_target).unwrap(), uri::parse_target_bytes(&abs_target).unwrap());
    assert!(host_valid(&h253_dot) && host_valid(&h253_pct));
    assert_eq!(
        (uri::parse_authority_bytes(&h253_dot).unwrap().port(), uri::parse_authority_bytes(&h253_pct).unwrap().port(), pa.form(), pa.port(), pb.form(), pb.port(), pb.path_slice(&abs_target)),
        (Some(65535), Some(65535), uri::TargetForm::Authority, Some(65535), uri::TargetForm::Absolute, Some(65535), Some(b"/ok".as_slice()))
    );
    #[cfg(feature = "alloc")]
    {
        let (mut sbuf, mut rbuf, mut h_buf, mut p_buf) = ([0u8; 256], [0u8; 256], [0u8; 1024], [0u8; 1024]);
        let (mut ss, mut rs, mut hs, mut ps) = (SliceSink::new(&mut sbuf), SliceSink::new(&mut rbuf), SliceSink::new(&mut h_buf), SliceSink::new(&mut p_buf));
        let (mut vv, mut rv, mut hv, mut pv) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (hdrs, long_val) = ([(b"Host".as_slice(), b"api.example.com".as_slice()), (b"Accept", b"application/json")], b"https://cdn.example.com/assets/app/bundle-0123456789abcdef.js?v=42&lang=en-US&enc=br".repeat(8));
        assert_eq!((encode_http1_request_head(b"GET", b"/v1/items", &hdrs, &cfg, &mut ss).unwrap(), ss.as_slice()), (encode_http1_request_head(b"GET", b"/v1/items", &hdrs, &cfg, &mut vv).unwrap(), vv.as_slice()));
        assert_eq!(
            (encode_http1_response_head(200, &[(b"Content-Type", b"text/plain")], &cfg, &mut rs).unwrap(), rs.as_slice()),
            (encode_http1_response_head(200, &[(b"Content-Type", b"text/plain")], &cfg, &mut rv).unwrap(), rv.as_slice())
        );
        assert_eq!((huffman::huffman_encode_shorter(&long_val, &mut hs), hs.as_slice()), (huffman::huffman_encode_shorter(&long_val, &mut hv), hv.as_slice()));
        binary_http::encode_string_prefixed(&long_val, 7, 0x80, 0, true, &mut ps).unwrap();
        binary_http::encode_string_prefixed(&long_val, 7, 0x80, 0, true, &mut pv).unwrap();
        assert_eq!(ps.as_slice(), pv.as_slice());
    }
}
#[test]
fn write_http1_target_host_and_response_content_length() {
    use binary_http::{write_http1_request, write_http1_response, BinaryHttpError as BHE};
    let mut out = [0u8; 512];
    for target in [b"//evil.com/path".as_slice(), b"relative/path", b"*", b"/bad%ZZpct", b"/frag#no", b"/sp ace", b"http://bad host/p"] {
        let (b, m, a, t, h, hs) = mk_req(b"GET", Some(target), Some(b"a.com"), None, &[]);
        assert_eq!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)), Err(BHE::HeaderSecurity(MalformedRequestTarget)), "should reject target {target:?}");
    }
    let (b, m, a, t, h, hs) = mk_req(b"CONNECT", Some(b"/not-authority"), Some(b"a.com:443"), None, &[]);
    assert_eq!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)), Err(BHE::InvalidPseudoHeader));
    for (method, target, authority) in [(b"GET".as_slice(), Some(b"/ok/path?q=1".as_slice()), Some(b"a.com".as_slice())), (b"OPTIONS", Some(b"*"), Some(b"a.com")), (b"CONNECT", None, Some(b"example.com:443"))] {
        let (b, m, a, t, h, hs) = mk_req(method, target, authority, None, &[]);
        assert!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)).is_ok());
    }
    for (auth, host, reg, ok) in [
        (Some(b"a.com".as_slice()), None, [(b"host".as_slice(), b"b.com".as_slice())].as_slice(), false),
        (None, Some(b"a.com".as_slice()), [(b"host".as_slice(), b"a.com".as_slice()), (b"host", b"b.com")].as_slice(), false),
        (None, Some(b"a.com".as_slice()), [(b"host".as_slice(), b"a.com".as_slice())].as_slice(), true),
    ] {
        let (b, m, a, t, h, hs) = mk_req(b"GET", Some(b"/"), auth, host, reg);
        let r = write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out));
        if ok {
            assert!(r.is_ok());
        } else {
            assert_eq!(r, Err(BHE::HeaderSecurity(DuplicateHost)));
        }
    }
    for status in [100u16, 102, 103, 204] {
        let ((b1, hs1), (b2, hs2)) = (mk_pairs(&[(b"content-length", b"0")]), mk_pairs(&[(b"x-ok", b"1")]));
        assert_eq!(write_http1_response(status, &hs1, &b1, &mut SliceSink::new(&mut out)), Err(BHE::HeaderSecurity(UnexpectedBody)));
        assert!(write_http1_response(status, &hs2, &b2, &mut SliceSink::new(&mut out)).is_ok());
    }
    for status in [200u16, 201, 304, 404] {
        let (b, hs) = mk_pairs(&[(b"content-length", b"5")]);
        assert!(write_http1_response(status, &hs, &b, &mut SliceSink::new(&mut out)).is_ok());
    }
}
#[test]
fn extensible_priority_strict_rfc9651_dictionary_parsing() {
    use binary_http::ExtensiblePriority;
    for (raw, exp) in [
        (b"u=1, u=9".as_slice(), ExtensiblePriority::DEFAULT),
        (b"u=1, u=?1", ExtensiblePriority::DEFAULT),
        (b"u=1, u", ExtensiblePriority::DEFAULT),
        (b"u=1, u=\"1\"", ExtensiblePriority::DEFAULT),
        (b"i, i=42", ExtensiblePriority::DEFAULT),
        (b"i=?1, i=\"x\"", ExtensiblePriority::DEFAULT),
        (b"i=?1, i=?0", ExtensiblePriority::DEFAULT),
        (b"u=1, i, u=5", ExtensiblePriority { urgency: 5, incremental: true }),
        (b"u=2;foo=bar, i=?1;baz=\"hello\\\"\", x=(1 2 \"a\"), b=:AQID:, d=1.5, t=foo/bar", ExtensiblePriority { urgency: 2, incremental: true }),
    ] {
        assert_eq!(ExtensiblePriority::parse(raw), Some(exp));
    }
    for bad in [
        b"u=1,".as_slice(),
        b", u=1",
        b"u=1, , i",
        b"u = 1",
        b"u= 1",
        b"u =1",
        b"u=1 ;a=1",
        b"U=1",
        b"I=?1",
        b"x=\"\\a\"",
        b"x=\"unterm",
        b"i=?2",
        b"i=?",
        b"u=1a",
        b"u=",
        b"u=--1",
        b"u=1.2.3",
        b"u=1;=1",
        b"b=:abc",
        b"b=:ab!:",
        b"l=(1 2",
    ] {
        assert_eq!(ExtensiblePriority::parse(bad), None, "should reject invalid RFC 9651 dictionary {bad:?}");
    }
    assert_eq!(
        (
            ExtensiblePriority::parse_headers([b"u=1".as_slice(), b"i"]),
            ExtensiblePriority::parse_headers([b"u=1".as_slice(), b"u=9"]),
            ExtensiblePriority::parse_headers([b"u=1".as_slice(), b"u=1,"]),
            ExtensiblePriority::parse_headers_or_default([b"u=1".as_slice(), b"u=1,"]),
            ExtensiblePriority::parse_headers(core::iter::empty::<&[u8]>())
        ),
        (Some(ExtensiblePriority { urgency: 1, incremental: true }), Some(ExtensiblePriority::DEFAULT), None, ExtensiblePriority::DEFAULT, Some(ExtensiblePriority::DEFAULT))
    );
}
#[test]
fn huffman_slice_verify_http1_pchar_known_header_and_uri_swar() {
    use binary_http::is_valid_strict_pchar;
    let cfg = SecureConfig::new();
    let corpus = b"GET /v1/users/profile?include=roles&lang=en-US&enc=br HTTP/1.1\r\nHost: api.example.com";
    for len in 0..=64 {
        let (input, elen) = (&corpus[..len], huffman::huffman_encoded_len(&corpus[..len]));
        for extra in [0usize, 1, 2, 3, 4, 8, 16] {
            let mut buf = vec![0xA5u8; elen + extra];
            let written = huffman::huffman_encode_into_slice(input, &mut buf).unwrap();
            assert!(written == elen && buf[written..].iter().all(|&b| b == 0xA5));
            #[cfg(feature = "alloc")]
            {
                let mut dec = Vec::new();
                huffman::huffman_decode(&buf[..written], &mut dec, len + 8).unwrap();
                assert_eq!(dec.as_slice(), input);
            }
        }
        if elen > 0 {
            assert_eq!(huffman::huffman_encode_into_slice(input, &mut vec![0xA5u8; elen - 1]), None);
        }
    }
    let (small_cfg, lax_cfg, head, too_big) =
        (cfg.with_max_head(64), cfg.with_strict_crlf(false), b"GET / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 100\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n");
    let with_body = [head.as_slice(), &[b'x'; 100]].concat();
    let vo = binary_http::verify_http1_request_head(&with_body, &small_cfg).unwrap();
    assert!(head.len() <= 64 && with_body.len() > 64 && too_big.len() > 64);
    assert_eq!((vo.consumed, vo.content_length, binary_http::verify_http1_request_head(too_big, &small_cfg)), (head.len(), Some(100), Err(TooLarge)));
    for bare_lf in [b"GET / HTTP/1.1\nHost: a.com\r\n\r\n".as_slice(), b"GET / HTTP/1.1\r\nHost: a.com\n\r\n", b"GET / HTTP/1.1\r\nHost: a.com\r\n\n", b"GET / HTTP/1.1\nHost: a.com\n\n"] {
        let v_lax = binary_http::verify_http1_request_head(bare_lf, &lax_cfg).unwrap();
        assert_eq!((binary_http::verify_http1_request_head(bare_lf, &cfg), v_lax.consumed, v_lax.version), (Err(BareLineEnding), bare_lf.len(), 1));
    }
    let pchar_oracle = |s: &[u8]| {
        s.iter().all(|&b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?'))
    };
    for len in [0usize, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33, 47, 48, 49, 63, 64] {
        let mut s = vec![b'a'; len];
        assert!(is_valid_strict_pchar(&s));
        if len > 0 {
            let mut pos_list = vec![0, len - 1, len / 2];
            pos_list.extend([3, 4, 7, 8, 15, 16, 31, 32].into_iter().filter(|&p| p < len));
            pos_list.sort_unstable();
            pos_list.dedup();
            for pos in pos_list {
                for b in 0u8..=255 {
                    s[pos] = b;
                    assert_eq!(is_valid_strict_pchar(&s), pchar_oracle(&s));
                }
                s[pos] = b'a';
            }
        }
    }
    for kh in KnownHeader::ALL {
        let lower = kh.as_str().as_bytes();
        let (upper, mixed): (Vec<u8>, Vec<u8>) = (lower.iter().map(u8::to_ascii_uppercase).collect(), lower.iter().enumerate().map(|(i, b)| if i & 1 == 0 { b.to_ascii_uppercase() } else { *b }).collect());
        assert_eq!((classify_known_header(lower), classify_known_header(&upper), classify_known_header(&mixed)), (Some(kh), Some(kh), Some(kh)));
    }
    for bad in [b"content\rlength".as_slice(), b"http\x12-settings", b"x\rforwarded\rfor", b"accept\rencoding", b"transfer\rencoding"] {
        assert_eq!(classify_known_header(bad), None);
    }
    for (raw, expect_ok) in [
        (b"https://api.example.com:8443/v1/items?a=1".as_slice(), true),
        (b"http://example.com/path", true),
        (b"https://[2001:db8::1]:8443/v1/items", true),
        (b"http://[::1]/", true),
        (b"http://[::ffff:192.0.2.1]:8080/x", true),
        (b"https://[::1", false),
        (b"https://[gggg::1]/", false),
        (b"https://[::1]:99999/", false),
        (b"ws://example.com/chat", true),
    ] {
        assert_eq!(uri::parse_target_bytes(raw).is_ok(), expect_ok);
    }
    assert!(host_valid(b"[2001:db8::1]:443") && host_valid(b"[::1]") && !host_valid(b"[::1") && !host_valid(b"[::1]:70000") && !host_valid(b"[gggg::1]"));
}
#[test]
fn single_pass_uri_and_field_block_ergonomics() {
    for len in [2usize, 5, 15, 16, 17, 24, 31, 32, 33, 48, 64, 65, 80] {
        let mut plain = vec![b'a'; len];
        plain[0] = b'/';
        let t = uri::parse_target_bytes(&plain).unwrap();
        assert_eq!((t.form(), t.path_slice(&plain), t.query_slice(&plain)), (uri::TargetForm::Origin, Some(plain.as_slice()), None));
        for qpos in [1usize, len / 2, len - 1] {
            let mut with_q = plain.clone();
            with_q[qpos] = b'?';
            if qpos + 2 < len {
                with_q[qpos + 2] = b'?';
            }
            let tq = uri::parse_target_bytes(&with_q).unwrap();
            assert_eq!((tq.path_slice(&with_q), tq.query_slice(&with_q)), (Some(&with_q[..qpos]), Some(&with_q[qpos + 1..])));
        }
    }
    for raw in [b"/a%20b?k=%2F1".as_slice(), b"/0123456789abcdef%20path?q=1&b=%2B2", b"/0123456789abcdef?q=%20val_0123456789abcdef", b"/0123456789abcdef0123456789abcdef%20x?y=1"] {
        let (q, t) = (raw.iter().position(|&b| b == b'?').unwrap(), uri::parse_target_bytes(raw).unwrap());
        assert_eq!((t.path_slice(raw), t.query_slice(raw)), (Some(&raw[..q]), Some(&raw[q + 1..])));
    }
    assert_eq!((uri::parse_target_bytes(b"/0123456789abcdef?bad space"), uri::parse_target_bytes(b"/a?bad\x01")), (Err(MalformedRequestTarget), Err(MalformedRequestTarget)));
    for (raw, kind, host, port) in [
        (b"example.com:443".as_slice(), uri::HostKind::RegName, b"example.com".as_slice(), 443u16),
        (b"127.0.0.1:8080", uri::HostKind::Ipv4, b"127.0.0.1", 8080),
        (b"[::1]:8443", uri::HostKind::Ipv6, b"[::1]", 8443),
        (b"example.com.:443", uri::HostKind::RegName, b"example.com.", 443),
        (b"exa%20mple.com:443", uri::HostKind::RegName, b"exa%20mple.com", 443),
    ] {
        let t = uri::parse_target_bytes(raw).unwrap();
        let a = t.authority().unwrap();
        assert_eq!((t.form(), a.kind(), a.host_slice(raw), a.port()), (uri::TargetForm::Authority, kind, host, Some(port)));
    }
    for bad in [b"example.com".as_slice(), b"example.com:", b":443", b"[::1]", b"[::1]:", b"[::1]:443/x", b"example.com:443/x", b"example.com/x:443", b"example.com?q=1:443", b"0x7f.0.0.1:80"] {
        assert_eq!(uri::parse_target_bytes(bad), Err(MalformedRequestTarget));
    }
    #[cfg(feature = "alloc")]
    {
        use binary_http::{FieldBlock, PROV_NEVER_INDEXED, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE};
        let mut fb = FieldBlock::new();
        let (ns, vs) = (fb.append_bytes(b":path"), fb.append_bytes(b"/ok"));
        fb.push_span_header_flags(Header { name: ns, value: vs }, PROV_VALID_NAME | PROV_VALID_VALUE | PROV_VALID_PCHAR);
        let (ns2, vs2) = (fb.append_bytes(b"authorization"), fb.append_bytes(b"Bearer tok"));
        fb.push_span_header_flags(Header { name: ns2, value: vs2 }, PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN | PROV_NEVER_INDEXED);
        let prov = fb.validation_provenance();
        assert_eq!(
            (prov.valid_name, prov.valid_value, prov.non_forbidden, prov.valid_pchar, fb.iter_with_flags().collect::<Vec<_>>()),
            (0b11, 0b11, 0b10, 0b01, vec![(b":path".as_slice(), b"/ok".as_slice(), false), (b"authorization", b"Bearer tok", true)])
        );
    }
    use huffman::{huffman_decode_into_slice_checked, huffman_encode_into, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR};
    for &(plain, exp_flags) in &[
        (b"".as_slice(), HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR),
        (b"x-custom-hdr", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_NAME | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_LOWER_TCHAR),
        (b"x_under_score", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_HAS_UNDERSCORE | HUFF_FLAG_LOWER_TCHAR),
        (b"gzip, deflate, br", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_HAS_OWS),
        (b" leading-space", HUFF_FLAG_HAS_OWS),
        (b"trailing-space ", HUFF_FLAG_HAS_OWS),
        (b"/api/v2/items/12345?filter=active&sort=asc&limit=50", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR),
    ] {
        let (mut enc_buf, mut exact, mut padded) = ([0u8; 128], [0u8; 128], [0u8; 160]);
        let mut sink = SliceSink::new(&mut enc_buf);
        huffman_encode_into(plain, &mut sink).unwrap();
        let enc = sink.as_slice();
        let ((n, f), (n2, f2)) = (huffman_decode_into_slice_checked(enc, &mut exact[..plain.len()]).unwrap(), huffman_decode_into_slice_checked(enc, &mut padded).unwrap());
        assert_eq!((&exact[..n], f, &padded[..n2], f2), (plain, exp_flags, plain, exp_flags));
    }
    #[cfg(feature = "alloc")]
    {
        use binary_http::{FieldBlock, FIELD_BLOCK_INLINE_PAD, PROV_NEVER_INDEXED, PROV_VALID_NAME, PROV_VALID_VALUE};
        let long_val = b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 ".repeat(2);
        let (mut wire, mut dec, mut enc_only, mut raw_wire, raw_150) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), vec![b'a'; 150]);
        binary_http::encode_string_prefixed(&long_val, 7, 0x80, 0, true, &mut wire).unwrap();
        huffman::huffman_encode(&long_val, &mut enc_only);
        huffman::huffman_decode(&enc_only, &mut dec, long_val.len()).unwrap();
        let mut fb = FieldBlock::new();
        let (sp, consumed, fl) = fb.decode_string_with_flags::<7, 0x80>(&wire, 512).unwrap();
        assert!(wire.len() > 100 && dec == long_val);
        assert_eq!((consumed, sp.as_slice(fb.buffer()), (fl & HUFF_FLAG_CLEAN_VALUE) != 0), (wire.len(), long_val.as_slice(), false));
        binary_http::encode_string_prefixed(&raw_150, 7, 0x80, 0, false, &mut raw_wire).unwrap();
        let (sp2, c2, f2) = fb.decode_string_with_flags::<7, 0x80>(&raw_wire, 512).unwrap();
        assert_eq!((c2, sp2.as_slice(fb.buffer()), f2), (raw_wire.len(), raw_150.as_slice(), 0));
        let (mut fb2, mut src_pad) = (FieldBlock::new(), b"cookiea=1".to_vec());
        src_pad.resize(src_pad.len() + FIELD_BLOCK_INLINE_PAD, 0);
        fb2.push_packed_pair_padded(&src_pad, 0, 9, 6, PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NEVER_INDEXED);
        assert_eq!((fb2.get(0), fb2.is_never_indexed(0)), (Some((b"cookie".as_slice(), b"a=1".as_slice())), true));
    }
}
#[test]
fn security_missing_final_crlf_obscured_headers_and_parsing_audit() {
    let (cfg, lax_us) = (SecureConfig::new(), SecureConfig::new().with_strict_no_underscores(false));
    for raw in [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: example.com",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Extra: 1\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX",
        b"GET / HTTP/1.1\r\nHost: example.com  \r\n",
    ] {
        assert_eq!((req(raw, &cfg, 1, false), req(raw, &cfg, 1, true)), (Err(BareLineEnding), Err(BareLineEnding)));
    }
    for raw in [b"GET / HTTP/1.0\r\n".as_slice(), b"GET / HTTP/1.0"] {
        assert_eq!((req(raw, &cfg, 0, false), req(raw, &cfg, 0, true)), (Err(BareLineEnding), Err(BareLineEnding)));
    }
    for (raw, status) in [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n".as_slice(), Some(200)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4", Some(200)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX", Some(200)),
        (b"HTTP/1.1 204 No Content\r\n", Some(204)),
        (b"HTTP/1.1 204 No Content", Some(204)),
    ] {
        assert_eq!((resp(raw, &cfg, 1, status, false), resp(raw, &cfg, 1, status, true)), (Err(BareLineEnding), Err(BareLineEnding)));
    }
    assert_eq!(
        (
            req(b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody", &cfg, 1, false).unwrap().content_length,
            resp(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone", &cfg, 1, Some(200), false).unwrap().content_length,
            resp(b"HTTP/1.1 204 No Content\r\n\r\n", &cfg, 1, Some(204), false).is_ok()
        ),
        (Some(4), Some(4), true)
    );
    for obscured in [
        b"T_E: trailers\r\n".as_slice(),
        b"_TE: trailers\r\n",
        b"TE_: trailers\r\n",
        b"Keep_Alive: timeout=5\r\n",
        b"keep_alive: timeout=5\r\n",
        b"Proxy_Connection: keep-alive\r\n",
        b"proxy_connection: keep-alive\r\n",
        b"Content_Length: 5\r\n",
        b"Transfer_Encoding: chunked\r\n",
        b"H_ost: evil.com\r\n",
        b"Con_nection: close\r\n",
        b"HTTP2_Settings: AAMAAABkAAQAAP__\r\n",
        b"Up_grade: websocket\r\n",
    ] {
        let (raw_req, raw_resp) = (qhdr(obscured), [b"HTTP/1.1 200 OK\r\n".as_slice(), obscured, b"\r\n"].concat());
        assert_eq!(
            (req(&raw_req, &lax_us, 1, false), req(&raw_req, &lax_us, 1, true), feed(&raw_req, &lax_us, 1, None), resp(&raw_resp, &lax_us, 1, Some(200), false), resp(&raw_resp, &lax_us, 1, Some(200), true)),
            (Err(UnderscoreInHeaderName), Err(UnderscoreInHeaderName), Err(UnderscoreInHeaderName), Err(UnderscoreInHeaderName), Err(UnderscoreInHeaderName))
        );
    }
    assert!(req(&qhdr(b"X_Custom_Header: ok\r\n"), &lax_us, 1, false).is_ok());
    assert_eq!(
        (parse_content_length(b"0042"), req(&qhdr(b"Content-Length: 0042\r\n"), &cfg, 1, false).unwrap().content_length, req(&qhdr(b"Content-Length: 0042\r\nContent-Length: 42\r\n"), &cfg, 1, false)),
        (Some(42), Some(42), Err(DuplicateContentLength))
    );
    for (raw, kind, host) in [(b"example.com:".as_slice(), uri::HostKind::RegName, b"example.com".as_slice()), (b"[::1]:", uri::HostKind::Ipv6, b"[::1]")] {
        let a = uri::parse_authority_bytes(raw).unwrap();
        assert!(host_valid(raw));
        assert_eq!((a.kind(), a.host_slice(raw), a.port(), uri::parse_target_bytes(raw)), (kind, host, None, Err(MalformedRequestTarget)));
    }
}
#[test]
fn unified_pipeline_terminating_crlf_and_outbound_obscured_parity() {
    let (cfg, lax_us) = (SecureConfig::new(), SecureConfig::new().with_strict_no_underscores(false));
    let (raw_req, hs_req) = (b"POST / HTTP/1.1\r\nHost: example.com \r\nContent-Length: 0\r\n", [hdr(17, 4, 23, 11), hdr(37, 14, 53, 1)]);
    let (raw_resp, hs_resp) = (b"HTTP/1.1 200 OK\r\nX-Pad: ok \r\nContent-Length: 0\r\n", [hdr(17, 5, 24, 2), hdr(29, 14, 45, 1)]);
    assert_eq!(
        (
            validate_preparsed_request_headers(raw_req, &hs_req, &cfg, Some(sp(5, 1)), 1, Some(sp(0, 4))),
            validate_request_headers_strict(raw_req, &hs_req, &cfg, Some(sp(5, 1)), 1, Some(sp(0, 4))),
            validate_preparsed_response_headers(raw_resp, &hs_resp, &cfg, 1, Some(200)),
            validate_response_headers(raw_resp, &hs_resp, &cfg, 1, Some(200))
        ),
        (Err(BareLineEnding), Err(BareLineEnding), Err(BareLineEnding), Err(BareLineEnding))
    );
    for (name, val) in [
        (b"T_E".as_slice(), b"trailers".as_slice()),
        (b"Keep_Alive", b"timeout=5"),
        (b"Proxy_Connection", b"keep-alive"),
        (b"Content_Length", b"0"),
        (b"Transfer_Encoding", b"chunked"),
        (b"H_ost", b"evil.com"),
        (b"Con_nection", b"close"),
        (b"HTTP2_Settings", b"AAMAAABkAAQAAP__"),
        (b"Up_grade", b"websocket"),
    ] {
        let mut buf = [0u8; 256];
        let mut sink = SliceSink::new(&mut buf);
        assert_eq!(encode_http1_request_head(b"GET", b"/", &[(b"Host", b"example.com"), (name, val)], &lax_us, &mut sink), Err(Http1EncodeError::Security(UnderscoreInHeaderName)));
        sink.clear();
        assert_eq!(encode_http1_response_head(200, &[(name, val)], &lax_us, &mut sink), Err(Http1EncodeError::Security(UnderscoreInHeaderName)));
    }
}
#[test]
fn write_http1_request_host_authority_and_value_control_free() {
    use binary_http::{write_http1_request, BinaryHttpError as BHE};
    let mut out = [0u8; 512];
    for (auth, host, reg, expected) in [
        (None, None, [].as_slice(), Err(BHE::HeaderSecurity(MissingHost))),
        (None, Some(b"a.com".as_slice()), [].as_slice(), Err(BHE::HeaderSecurity(MissingHost))),
        (None, Some(b"a.com".as_slice()), [(b"host".as_slice(), b"b.com".as_slice())].as_slice(), Err(BHE::HeaderSecurity(HostAuthorityMismatch))),
        (Some(b"a.com".as_slice()), Some(b"b.com".as_slice()), [(b"host".as_slice(), b"b.com".as_slice())].as_slice(), Err(BHE::HeaderSecurity(HostAuthorityMismatch))),
        (Some(b"a.com".as_slice()), Some(b"a.com".as_slice()), [].as_slice(), Err(BHE::HeaderSecurity(MissingHost))),
        (Some(b"A.COM".as_slice()), Some(b"a.com".as_slice()), [(b"host".as_slice(), b"a.com".as_slice())].as_slice(), Ok(())),
    ] {
        let (b, m, a, t, h, hs) = mk_req(b"GET", Some(b"/"), auth, host, reg);
        assert_eq!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)).map(|_| ()), expected, "auth={auth:?} host={host:?} reg={reg:?}");
    }
    for len in [0usize, 1, 7, 8, 15, 16, 31, 32, 33, 63, 64, 97, 130] {
        let mut v = vec![b'a'; len];
        assert!(value_control_free(&v));
        if len > 0 {
            for bad in [0x00u8, 0x0a, 0x0d, 0x1f, 0x7f] {
                for pos in [0, len / 2, len - 1] {
                    v[pos] = bad;
                    assert!(!value_control_free(&v), "len={len} pos={pos} bad={bad:#x}");
                    v[pos] = b'a';
                }
            }
            v[len / 2] = b'\t';
            assert!(value_control_free(&v));
        }
    }
}
#[test]
fn string_codec_arena_compaction_and_verify_http1_swar() {
    #[cfg(feature = "alloc")]
    {
        use binary_http::{decode_string_prefixed, encode_string_prefixed, encode_string_prefixed_vec, StringCodecError};
        let mut dst = Vec::new();
        for bad_bits in [0u8, 9, 16, 255] {
            assert_eq!(decode_string_prefixed(&[0x01, b'a'], bad_bits, 0x80, &mut dst, 64), Err(StringCodecError::IntegerOverflow));
        }
        for s in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"no-cache",
            b"api.example.com",
            b"application/json; charset=utf-8",
            b"/v1/orders/2026/summary?limit=50&currency=USD",
            b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0",
            &[b'x'; 135],
            &[0x80, 0xff, b'a', b'b', 0x01, 0x7f, b'z'],
        ] {
            let (mut v1, mut v2, mut dec) = (Vec::new(), Vec::new(), Vec::new());
            encode_string_prefixed(s, 7, 0x80, 0, true, &mut v1).unwrap();
            encode_string_prefixed_vec(s, 7, 0x80, 0, true, &mut v2);
            assert_eq!((v1.as_slice(), decode_string_prefixed(&v1, 7, 0x80, &mut dec, s.len() + 16).unwrap(), dec.as_slice()), (v2.as_slice(), v1.len(), s));
        }
        let mut arena: binary_http::DynamicArena<u8> = binary_http::DynamicArena::new(256);
        for i in 0u32..400 {
            let pair = format!("x-hdr-{i:04}val-{i:04}-payload-0123456789abcdef");
            assert_eq!((arena.insert_packed(pair.as_bytes(), 10, (i & 7) as u8, true).unwrap(), arena.get_newest(0)), (i as u64, Some((&pair.as_bytes()[..10], &pair.as_bytes()[10..]))));
        }
        assert!(arena.size() <= 256 && arena.buffer().len() <= 4096 + 256);
    }
    let (mut enc, mut dec, cfg) = ([0u8; 32], [0u8; 32], SecureConfig::new());
    let mut sink = SliceSink::new(&mut enc);
    binary_http::huffman::huffman_encode_into(b"a\0b", &mut sink).unwrap();
    let (n, flags) = binary_http::huffman::huffman_decode_into_slice_checked(sink.as_slice(), &mut dec).unwrap();
    assert_eq!((&dec[..n], flags), (b"a\0b".as_slice(), 0));
    for nlen in [1usize, 15, 16, 17, 32, 33] {
        let mut raw = Vec::from(&b"GET / HTTP/1.1\r\nHost: example.com\r\n"[..]);
        raw.extend(core::iter::repeat_n(b'a', nlen));
        raw.extend_from_slice(b": ");
        raw.extend(core::iter::repeat_n(b'v', nlen));
        raw.extend_from_slice(b"\r\n\r\n");
        assert_eq!(binary_http::verify_http1_request_head(&raw, &cfg).unwrap().header_count, 2);
    }
    assert_eq!(
        (
            binary_http::verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-!#$%&'*+^`|~: ok\tval\x80\r\n\r\n", &cfg).unwrap().header_count,
            binary_http::verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Long-Header-Name: 0123456789abcdef\x01ok\r\n\r\n", &cfg),
            binary_http::verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Bad Name\n\r\n", &cfg)
        ),
        (2, Err(SecureError::Parse(ParseError::Invalid)), Err(SecureError::BareLineEnding))
    );
}
#[test]
fn forbidden_trailer_name_41_entry_rfc9110_matcher() {
    const ALL_41: &[&[u8]] = &[
        b"te",
        b"age",
        b"via",
        b"date",
        b"host",
        b"vary",
        b"range",
        b"cookie",
        b"expect",
        b"pragma",
        b"expires",
        b"trailer",
        b"upgrade",
        b"warning",
        b"if-match",
        b"if-range",
        b"location",
        b"forwarded",
        b"connection",
        b"keep-alive",
        b"set-cookie",
        b"retry-after",
        b"content-type",
        b"max-forwards",
        b"authorization",
        b"cache-control",
        b"content-range",
        b"if-none-match",
        b"content-length",
        b"http2-settings",
        b"content-encoding",
        b"content-location",
        b"proxy-connection",
        b"www-authenticate",
        b"if-modified-since",
        b"transfer-encoding",
        b"proxy-authenticate",
        b"authentication-info",
        b"if-unmodified-since",
        b"proxy-authorization",
        b"proxy-authentication-info",
    ];
    assert_eq!(ALL_41.len(), 41);
    for &name in ALL_41 {
        let (upper, mixed): (Vec<u8>, Vec<u8>) = (name.iter().map(u8::to_ascii_uppercase).collect(), name.iter().enumerate().map(|(i, &b)| if i % 2 == 0 { b.to_ascii_uppercase() } else { b }).collect());
        assert!(is_forbidden_trailer_name(name) && is_forbidden_trailer_name(&upper) && is_forbidden_trailer_name(&mixed));
    }
    for allowed in [b"".as_slice(), b"grpc-status", b"grpc-message", b"etag", b"digest", b"server-timing", b"x-checksum", b"content-md5"] {
        assert!(!is_forbidden_trailer_name(allowed));
    }
    let (cfg, all_clean) = (SecureConfig::default(), binary_http::ValidationProvenance { valid_name: u64::MAX, valid_value: u64::MAX, non_forbidden: u64::MAX, valid_pchar: u64::MAX });
    for &name in ALL_41 {
        let (buf, hdrs) = mk_pairs(&[(name, b"1")]);
        assert_eq!(
            (binary_http::validate_trailers::<true>(&hdrs, &buf, all_clean, &cfg), binary_http::validate_trailers::<false>(&hdrs, &buf, all_clean, &cfg)),
            (Err(binary_http::BinaryHttpError::ForbiddenHeader), Err(binary_http::BinaryHttpError::ForbiddenHeader))
        );
    }
    let (ok_buf, ok_hdrs) = mk_pairs(&[(b"grpc-status", b"0"), (b"x-checksum", b"sha256=ok")]);
    assert!(binary_http::validate_trailers::<true>(&ok_hdrs, &ok_buf, all_clean, &cfg).is_ok() && binary_http::validate_trailers::<false>(&ok_hdrs, &ok_buf, all_clean, &cfg).is_ok());
}
#[test]
fn binary_http_is_sensitive_header_const_matcher() {
    const SENSITIVE_TRUE: bool = binary_http::is_sensitive_header(b"x-api-key")
        && binary_http::is_sensitive_header(b"X-API-Key")
        && binary_http::is_sensitive_header(b"cookie")
        && binary_http::is_sensitive_header(b"set-cookie")
        && binary_http::is_sensitive_header(b"authorization")
        && binary_http::is_sensitive_header(b"proxy-authorization");
    const SENSITIVE_FALSE: bool = !binary_http::is_sensitive_header(b"")
        && !binary_http::is_sensitive_header(b":authority")
        && !binary_http::is_sensitive_header(b":cookie")
        && !binary_http::is_sensitive_header(b"content-type")
        && !binary_http::is_sensitive_header(b"x-api-keys");
    const {
        assert!(SENSITIVE_TRUE && SENSITIVE_FALSE);
    }
    for name in [b"Cookie".as_slice(), b"X-API-Key", b"Set-Cookie", b"Authorization", b"Proxy-Authorization"] {
        assert!(binary_http::is_sensitive_header(name));
    }
    for name in [b"".as_slice(), b":method", b":path", b"host", b"x-custom", b"user-agent"] {
        assert!(!binary_http::is_sensitive_header(name));
    }
}

mod consistency {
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
        let (mut hop, via_hop, mut buf) = (ForwardedElement::empty(), ViaHop { protocol_name: Some(b"HTTP"), protocol_version: b"2", received_by: b"edge1", comment: None }, [0u8; 256]);
        hop.for_node = Some(Node { id: NodeId::Ipv4(b"10.0.0.1"), port: None });
        let mut sink = SliceSink::new(&mut buf);
        append_forwarded(Some(b"for=192.0.2.1;\tproto=https,\tfor=198.51.100.1;ext=\"a\tb\""), &hop, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"for=192.0.2.1;\tproto=https,\tfor=198.51.100.1;ext=\"a\tb\", for=10.0.0.1");
        sink.clear();
        append_x_forwarded_for(Some(b"192.0.2.1,\t198.51.100.1"), b"10.0.0.1", &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"192.0.2.1,\t198.51.100.1, 10.0.0.1");
        sink.clear();
        append_via(Some(b"1.1\tproxy1,\t1.1\tproxy2 (a\tb)"), &via_hop, &mut sink).unwrap();
        assert_eq!(sink.as_slice(), b"1.1\tproxy1,\t1.1\tproxy2 (a\tb), HTTP/2 edge1");
        for bad in [b"for=192.0.2.1\r\n".as_slice(), b"for=192.0.2.1;ext=\"a\x00b\"", b"for=192.0.2.1;ext=\"a\x7fb\"", b"for=192.0.2.1;ext=\"a\x80b\"", b"for=192.0.2.1;ext=\"a\xffb\""] {
            let mut s = SliceSink::new(&mut buf);
            assert_eq!((append_forwarded(Some(bad), &hop, &mut s), s.as_slice().is_empty()), (Err(marbhttp_header_secure::forwarded::ForwardedError::InvalidSyntax), true));
        }
        for bad in [b"192.0.2.1\r\n".as_slice(), b"192.0.2.1\x00", b"192.0.2.1\x7f", b"192.0.2.1\x80"] {
            let mut s = SliceSink::new(&mut buf);
            assert_eq!((append_x_forwarded_for(Some(bad), b"10.0.0.1", &mut s), s.as_slice().is_empty()), (Err(marbhttp_header_secure::forwarded::ForwardedError::InvalidNode), true));
        }
        for bad in [b"1.1 proxy1\r\n".as_slice(), b"1.1 proxy1 (a\x00b)", b"1.1 proxy1 (a\x7fb)", b"1.1 proxy1 (a\x80b)", b"1.1 proxy1 (a\xffb)"] {
            let mut s = SliceSink::new(&mut buf);
            assert_eq!((append_via(Some(bad), &via_hop, &mut s), s.as_slice().is_empty()), (Err(marbhttp_header_secure::forwarded::ForwardedError::InvalidVia), true));
        }
        let _ = &mut hop;
    }
    #[test]
    fn challenge_iter_comma_only_and_empty_yield_empty_error() {
        for raw in [b"".as_slice(), b" ", b"\t ", b",", b",,", b", ,", b" , \t , "] {
            let mut it = parse_challenges(raw);
            assert_eq!((it.next(), it.next()), (Some(Err(AuthError::Empty)), None));
        }
        let (mut it, mut ctl) = (parse_challenges(b", , Basic realm=\"api\", , "), parse_challenges(b",\r\n"));
        assert_eq!((it.next().unwrap().unwrap().scheme, it.next(), ctl.next(), ctl.next()), (AuthScheme::Basic, None, Some(Err(AuthError::InvalidControlByte)), None));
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
        assert!(assert_err(wrapped) == SecureError::MissingHost.to_string() && wrapped.source().is_some());
        for e in [BodyTrackerError::BodyTooLarge, BodyTrackerError::ContentLengthMismatch] {
            assert_err(e);
            assert!(e.source().is_none());
        }
        for e in [HuffmanError::InvalidCode, HuffmanError::OutputTooLarge] {
            assert_err(e);
            assert!(e.source().is_none() && matches!(e, HuffmanError::InvalidCode | HuffmanError::OutputTooLarge));
        }
    }
    #[test]
    fn cors_header_list_and_request_headers_reject_wildcard_consistently() {
        assert_eq!(
            (parse_allow_headers(b"*"), parse_allow_headers(b" \t*\t "), parse_expose_headers(b"*"), parse_request_headers(b"*")),
            (Ok(CorsHeaderList::Any), Ok(CorsHeaderList::Any), Ok(CorsHeaderList::Any), Err(CorsError::InvalidHeaderName))
        );
        for bad in [b"*, X-Custom".as_slice(), b"X-Custom, *", b"*, *", b"*,", b", *", b"Content-Type, *, X-Trace"] {
            assert_eq!((parse_allow_headers(bad), parse_expose_headers(bad), parse_request_headers(bad)), (Err(CorsError::InvalidHeaderName), Err(CorsError::InvalidHeaderName), Err(CorsError::InvalidHeaderName)));
        }
        let mut buf = [0u8; 64];
        let mut sink = SliceSink::new(&mut buf);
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
        set.clear();
        assert_eq!((set.len(), set.capacity()), (0, 0));
        for k in [0u64, 1, 7, 1024, u64::MAX] {
            assert!(set.insert(k) && map.insert(k, k).is_none());
        }
        let cap_before = set.capacity();
        assert!(cap_before >= 16 && cap_before == map.capacity() && set.len() == 5);
        set.clear();
        map.clear();
        assert_eq!((set.len(), set.is_empty(), set.capacity(), map.capacity()), (0, true, cap_before, cap_before));
        for k in [0u64, 1, 7, 1024, u64::MAX] {
            assert!(!set.contains(k));
        }
        assert!(set.insert(u64::MAX) && set.insert(99) && set.len() == 2 && set.capacity() == cap_before && set.contains(u64::MAX) && set.contains(99));
    }
    #[cfg(feature = "alloc")]
    #[test]
    fn bounded_id_set_fifo_eviction_dedup_cap_zero_and_sentinel() {
        use marbhttp_header_secure::binary_http::BoundedIdSet;
        let mut b = BoundedIdSet::with_seed(7);
        assert!(b.is_empty() && !b.contains(1));
        assert!(!b.insert(1, 0) && b.is_empty());
        assert!(b.insert(10, 3) && b.insert(20, 3) && b.insert(u64::MAX, 3));
        assert_eq!(b.len(), 3);
        assert!(!b.insert(20, 3)); // duplicate does not evict
        assert!(b.contains(10) && b.contains(20) && b.contains(u64::MAX));
        assert!(b.insert(30, 3)); // evicts 10 (oldest)
        assert!(!b.contains(10) && b.contains(20) && b.contains(u64::MAX) && b.contains(30) && b.len() == 3);
        assert!(b.insert(40, 2)); // shrinking cap evicts 20 and u64::MAX
        assert!(!b.contains(20) && !b.contains(u64::MAX) && b.contains(30) && b.contains(40) && b.len() == 2);
        b.clear();
        assert!(b.is_empty() && !b.contains(30) && !b.contains(40));
    }
}

mod security_and_api_parity {
    use marbhttp_header_secure::{
        content_disposition::{ContentDisposition, DispositionError, DispositionType, ExtValue},
        parse_hsts, ByteSink, HstsError, SliceSink, StrictTransportSecurity,
    };
    #[cfg(feature = "alloc")]
    use marbhttp_header_secure::{
        encode_http1_request_head, encode_http1_request_head_map, encode_http1_response_head, encode_http1_response_head_map, sanitize_hop_by_hop, HeaderMap, Http1EncodeError, KnownHeader, ParseError, RequestHead,
        ResponseHead, SecureConfig, SecureError,
    };

    #[test]
    fn content_disposition_encode_rejects_all_control_bytes() {
        let mut ctl_bytes: Vec<u8> = (0x00u8..=0x1Fu8).collect();
        ctl_bytes.push(0x7F);

        for &b in &ctl_bytes {
            let mut raw_buf = [0u8; 256];
            let mut out = SliceSink::new(&mut raw_buf);
            out.push_slice(b"PREFIX:").unwrap();
            let start = out.len();

            // 1. DispositionType::Other
            let dt_bytes = [b'x', b, b'y'];
            let cd_dt = ContentDisposition { kind: DispositionType::Other(&dt_bytes), name: None, name_quoted: false, filename: None, filename_quoted: false, filename_ext: None };
            assert_eq!(cd_dt.encode(&mut out), Err(DispositionError::ControlChar), "dt byte 0x{b:02x}");
            assert_eq!(out.len(), start);

            // 2. name
            let name_bytes = [b'f', b, b'1'];
            let cd_name = ContentDisposition { kind: DispositionType::FormData, name: Some(&name_bytes), name_quoted: false, filename: None, filename_quoted: false, filename_ext: None };
            assert_eq!(cd_name.encode(&mut out), Err(DispositionError::ControlChar), "name byte 0x{b:02x}");
            assert_eq!(out.len(), start);

            // 3. filename (raw, quoted with space, and escaped backslash)
            let fn_raw = [b'a', b, b'z'];
            let cd_fn = ContentDisposition { kind: DispositionType::Attachment, name: None, name_quoted: false, filename: Some(&fn_raw), filename_quoted: false, filename_ext: None };
            assert_eq!(cd_fn.encode(&mut out), Err(DispositionError::ControlChar), "filename byte 0x{b:02x}");
            assert_eq!(out.len(), start);

            let fn_esc = [b'a', b'\\', b, b'z'];
            let cd_fn_esc = ContentDisposition { kind: DispositionType::Attachment, name: None, name_quoted: false, filename: Some(&fn_esc), filename_quoted: true, filename_ext: None };
            assert_eq!(cd_fn_esc.encode(&mut out), Err(DispositionError::ControlChar), "filename escaped byte 0x{b:02x}");
            assert_eq!(out.len(), start);

            // 4. filename* charset, language, raw value, and percent-encoded value
            let cs_bad = [b'U', b, b'8'];
            let cd_cs = ContentDisposition {
                kind: DispositionType::Attachment,
                name: None,
                name_quoted: false,
                filename: None,
                filename_quoted: false,
                filename_ext: Some(ExtValue { charset: &cs_bad, language: None, value: b"ok.txt" }),
            };
            assert_eq!(cd_cs.encode(&mut out), Err(DispositionError::ControlChar), "ext charset byte 0x{b:02x}");
            assert_eq!(out.len(), start);

            let lang_bad = [b'e', b, b'n'];
            let cd_lang = ContentDisposition {
                kind: DispositionType::Attachment,
                name: None,
                name_quoted: false,
                filename: None,
                filename_quoted: false,
                filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(&lang_bad), value: b"ok.txt" }),
            };
            assert_eq!(cd_lang.encode(&mut out), Err(DispositionError::ControlChar), "ext lang byte 0x{b:02x}");
            assert_eq!(out.len(), start);

            let val_raw = [b'a', b, b'b'];
            let cd_val = ContentDisposition {
                kind: DispositionType::Attachment,
                name: None,
                name_quoted: false,
                filename: None,
                filename_quoted: false,
                filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(b"en"), value: &val_raw }),
            };
            assert_eq!(cd_val.encode(&mut out), Err(DispositionError::ControlChar), "ext raw val byte 0x{b:02x}");
            assert_eq!(out.len(), start);

            let pct_str = format!("file%{b:02X}.txt");
            let cd_pct = ContentDisposition {
                kind: DispositionType::Attachment,
                name: None,
                name_quoted: false,
                filename: None,
                filename_quoted: false,
                filename_ext: Some(ExtValue { charset: b"UTF-8", language: None, value: pct_str.as_bytes() }),
            };
            assert_eq!(cd_pct.encode(&mut out), Err(DispositionError::ControlChar), "ext pct val byte 0x{b:02x}");
            assert_eq!(out.len(), start);
        }

        // Valid round-trip still works cleanly.
        let valid = ContentDisposition {
            kind: DispositionType::Attachment,
            name: Some(b"upload"),
            name_quoted: false,
            filename: Some(b"report 2026.pdf"),
            filename_quoted: true,
            filename_ext: Some(ExtValue { charset: b"UTF-8", language: Some(b"en"), value: b"report%202026.pdf" }),
        };
        let mut raw_buf = [0u8; 256];
        let mut out = SliceSink::new(&mut raw_buf);
        let n = valid.encode(&mut out).unwrap();
        assert_eq!(&out.as_slice()[..n], b"attachment; name=\"upload\"; filename=\"report 2026.pdf\"; filename*=UTF-8'en'report%202026.pdf");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn single_pass_http1_slice_encode_parity_and_rollback() {
        let cfg = SecureConfig::new();
        let long_val = vec![b'x'; 512];
        let hdrs: Vec<(&[u8], &[u8])> = vec![(b"Host", b"api.example.com"), (b"User-Agent", b"marbhttp/0.1"), (b"Accept", b"application/json"), (b"X-Long-Header", &long_val), (b"Content-Length", b"42")];
        let mut map = HeaderMap::new();
        for &(n, v) in &hdrs {
            map.append(n, v).unwrap();
        }

        // Request parity (Vec + SliceSink)
        let (mut v_slice, mut v_map) = (Vec::new(), Vec::new());
        let n_s = encode_http1_request_head(b"POST", b"/v1/items?limit=10", &hdrs, &cfg, &mut v_slice).unwrap();
        let n_m = encode_http1_request_head_map(b"POST", b"/v1/items?limit=10", &map, &cfg, &mut v_map).unwrap();
        assert_eq!(n_s, n_m);
        assert_eq!(v_slice, v_map);

        // SliceSink exact capacity + every underflow boundary rolls back cleanly
        let mut exact = vec![0u8; n_s];
        let mut sink = SliceSink::new(&mut exact);
        assert_eq!(encode_http1_request_head(b"POST", b"/v1/items?limit=10", &hdrs, &cfg, &mut sink), Ok(n_s));
        assert_eq!(sink.as_slice(), v_slice.as_slice());

        for cap in 0..n_s {
            let mut buf = vec![0xAAu8; cap + 4];
            let mut s = SliceSink::new(&mut buf[..cap]);
            assert_eq!(encode_http1_request_head(b"POST", b"/v1/items?limit=10", &hdrs, &cfg, &mut s), Err(Http1EncodeError::BufferTooSmall));
            assert_eq!(s.len(), 0);
        }

        // Validation error mid-header rolls back Vec prefix
        let mut bad_hdrs = hdrs.clone();
        bad_hdrs.push((b"X-Bad", b"ok\r\nInjected: 1"));
        let mut pre = b"KEEP".to_vec();
        assert_eq!(encode_http1_request_head(b"GET", b"/", &bad_hdrs, &cfg, &mut pre), Err(Http1EncodeError::Security(SecureError::MalformedHeaderValue)));
        assert_eq!(pre, b"KEEP");

        // Response parity + rollback
        let (mut r_slice, mut r_map) = (Vec::new(), Vec::new());
        let rn_s = encode_http1_response_head(201, &hdrs, &cfg, &mut r_slice).unwrap();
        let rn_m = encode_http1_response_head_map(201, &map, &cfg, &mut r_map).unwrap();
        assert_eq!(rn_s, rn_m);
        assert_eq!(r_slice, r_map);

        let mut pre_r = b"KEEP".to_vec();
        assert_eq!(encode_http1_response_head(200, &bad_hdrs, &cfg, &mut pre_r), Err(Http1EncodeError::Security(SecureError::MalformedHeaderValue)));
        assert_eq!(pre_r, b"KEEP");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn request_response_head_builders_and_hop_by_hop_sanitization() {
        let cfg = SecureConfig::new();
        assert_eq!(RequestHead::new(b"", b"/").unwrap_err(), SecureError::UnknownMethod);
        assert_eq!(RequestHead::new(b"GET", b"/bad target").unwrap_err(), SecureError::MalformedRequestTarget);
        assert_eq!(ResponseHead::new(99).unwrap_err(), SecureError::Parse(ParseError::Invalid));
        assert_eq!(ResponseHead::new(600).unwrap_err(), SecureError::Parse(ParseError::Invalid));

        let mut req = RequestHead::new(b"GET", b"/proxy")
            .unwrap()
            .header(KnownHeader::Host, b"origin.example")
            .unwrap()
            .header(KnownHeader::Connection, b"keep-alive, te, X-Custom-Hop, Content-Language")
            .unwrap()
            .header(b"Keep-Alive", b"timeout=5")
            .unwrap()
            .header(b"Proxy-Connection", b"keep-alive")
            .unwrap()
            .header(KnownHeader::Te, b"gzip, trailers")
            .unwrap()
            .header(KnownHeader::Trailer, b"X-Checksum")
            .unwrap()
            .header(KnownHeader::TransferEncoding, b"chunked")
            .unwrap()
            .header(KnownHeader::Upgrade, b"h2c")
            .unwrap()
            .header(b"X-Custom-Hop", b"secret")
            .unwrap()
            .header(KnownHeader::ContentLanguage, b"en")
            .unwrap()
            .header(b"X-End-To-End", b"keep")
            .unwrap();

        // Keep TE: trailers
        let mut req_keep = req.clone();
        req_keep.sanitize_hop_by_hop(true);
        assert_eq!(req_keep.headers().get(KnownHeader::Host), Some(b"origin.example".as_slice()));
        assert_eq!(req_keep.headers().get(b"x-end-to-end"), Some(b"keep".as_slice()));
        assert_eq!(req_keep.headers().get(KnownHeader::Te), Some(b"trailers".as_slice()));
        for dropped in [b"connection".as_slice(), b"keep-alive", b"proxy-connection", b"trailer", b"transfer-encoding", b"upgrade", b"x-custom-hop", b"content-language"] {
            assert!(!req_keep.headers().contains_key(dropped), "should drop {}", core::str::from_utf8(dropped).unwrap());
        }

        // Drop TE when keep_te_trailers is false
        req.sanitize_hop_by_hop(false);
        assert!(!req.headers().contains_key(KnownHeader::Te));

        // Also test TE without trailers is dropped even when keep_te_trailers == true
        let mut map = HeaderMap::new();
        map.insert(KnownHeader::Te, b"gzip, deflate").unwrap();
        sanitize_hop_by_hop(&mut map, true);
        assert!(!map.contains_key(KnownHeader::Te));

        // ResponseHead encoding with canonical reason
        let resp = ResponseHead::new(404).unwrap().header(KnownHeader::ContentLength, b"0").unwrap();
        assert_eq!(resp.reason(), "Not Found");
        let mut out = Vec::new();
        resp.encode_http1(&cfg, &mut out).unwrap();
        assert_eq!(out, b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n");
    }

    #[test]
    fn strict_transport_security_rfc6797_parse_and_encode() {
        let h = parse_hsts(b"max-age=31536000; includeSubDomains; preload").unwrap();
        assert_eq!(h, StrictTransportSecurity::new(31_536_000).with_include_sub_domains(true).with_preload(true));

        // Case-insensitive, quoted max-age, extension directive, trailing semicolon
        let h2 = StrictTransportSecurity::parse(b"MAX-AGE=\"604800\" ; INCLUDESUBDOMAINS ; custom=foo ; ").unwrap();
        assert_eq!(h2, StrictTransportSecurity::new(604_800).with_include_sub_domains(true));

        // Quoted with escaped digit and u64::MAX
        let h3 = parse_hsts(b"max-age=\"1\\23\"").unwrap();
        assert_eq!(h3.max_age, 123);
        let h_max = parse_hsts(b"max-age=18446744073709551615").unwrap();
        assert_eq!(h_max.max_age, u64::MAX);

        // Format / Display / encode round-trip
        let mut buf = [0u8; 64];
        let n = h.format_into(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"max-age=31536000; includeSubDomains; preload");
        assert_eq!(h.to_string(), "max-age=31536000; includeSubDomains; preload");
        assert!(h.format_into(&mut buf[..10]).is_none());

        let mut small = [0u8; 10];
        let mut sink = SliceSink::new(&mut small);
        assert_eq!(h.encode(&mut sink), Err(marbhttp_header_secure::SinkOverflow));
        assert_eq!(sink.len(), 0);

        // Error cases
        assert_eq!(parse_hsts(b""), Err(HstsError::MissingMaxAge));
        assert_eq!(parse_hsts(b"includeSubDomains; preload"), Err(HstsError::MissingMaxAge));
        assert_eq!(parse_hsts(b"max-age=10; max-age=20"), Err(HstsError::DuplicateDirective));
        assert_eq!(parse_hsts(b"max-age=10; includeSubDomains; includeSubDomains"), Err(HstsError::DuplicateDirective));
        assert_eq!(parse_hsts(b"max-age=10; preload; preload"), Err(HstsError::DuplicateDirective));
        assert_eq!(parse_hsts(b"max-age=10; includeSubDomains=true"), Err(HstsError::InvalidSyntax));
        assert_eq!(parse_hsts(b"max-age=10; preload=1"), Err(HstsError::InvalidSyntax));
        assert_eq!(parse_hsts(b"max-age"), Err(HstsError::InvalidMaxAge));
        assert_eq!(parse_hsts(b"max-age=-1"), Err(HstsError::InvalidMaxAge));
        assert_eq!(parse_hsts(b"max-age=99999999999999999999999"), Err(HstsError::InvalidMaxAge));
        assert_eq!(parse_hsts(b"max-age=\"123"), Err(HstsError::InvalidSyntax));
    }
}

mod validate_and_auth_perf {
    use marbhttp_header_secure::{
        auth::{encode_challenge, parse_authorization, parse_challenges, AuthError, AuthParam, AuthPayload, AuthScheme, Credentials},
        host_valid, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, FramingState, Header, SecureConfig, SecureError, SliceSink, Span,
    };

    fn build_req_with_headers(method: &[u8], path: &[u8], ver: u8, headers: &[(&[u8], &[u8])]) -> (Vec<u8>, Span, Span, Vec<Header>) {
        let (mut buf, ms) = (Vec::new(), Span { off: 0, len: method.len() as u32 });
        buf.extend_from_slice(method);
        buf.push(b' ');
        let ps = Span { off: buf.len() as u32, len: path.len() as u32 };
        buf.extend_from_slice(path);
        buf.extend_from_slice(if ver == 1 { b" HTTP/1.1\r\n" } else { b" HTTP/1.0\r\n" });
        let mut hs = Vec::with_capacity(headers.len());
        for &(k, v) in headers {
            let no = buf.len() as u32;
            buf.extend_from_slice(k);
            buf.extend_from_slice(b": ");
            let vo = buf.len() as u32;
            buf.extend_from_slice(v);
            buf.extend_from_slice(b"\r\n");
            hs.push(Header { name: Span { off: no, len: k.len() as u32 }, value: Span { off: vo, len: v.len() as u32 } });
        }
        buf.extend_from_slice(b"\r\n");
        (buf, ms, ps, hs)
    }
    #[test]
    fn auth_digest_and_multi_challenge_edge_cases() {
        let digest = concat!(
            "Digest username=\"Mufasa\\\"Jr\\\\1\", realm = \"http-auth@example.org\", ",
            "uri=\"/dir/index.html\", , algorithm=SHA-256, ",
            "nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v0123456789abcdef0123456789\", ",
            "nc = 00000001, cnonce=\"f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ\", ",
            "qop=auth, response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\", ",
            "very-long-custom-param-name-exceeding-16-bytes=long-unquoted-token-value-1234567890, "
        );
        let Credentials::Digest(it) = parse_authorization(digest.as_bytes()).unwrap() else { panic!("expected Digest") };
        let p: Vec<AuthParam<'_>> = it.collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(
            (p.len(), (p[0].name, p[0].value, p[0].quoted), (p[1].name, p[1].value, p[1].quoted), (p[3].name, p[3].value, p[3].quoted), (p[5].name, p[5].value, p[5].quoted), (p[9].name, p[9].value, p[9].quoted)),
            (
                10,
                (b"username".as_slice(), b"Mufasa\\\"Jr\\\\1".as_slice(), true),
                (b"realm".as_slice(), b"http-auth@example.org".as_slice(), true),
                (b"algorithm".as_slice(), b"SHA-256".as_slice(), false),
                (b"nc".as_slice(), b"00000001".as_slice(), false),
                (b"very-long-custom-param-name-exceeding-16-bytes".as_slice(), b"long-unquoted-token-value-1234567890".as_slice(), false)
            )
        );
        for &(raw, err) in &[
            (b"Digest bad=\x00".as_slice(), AuthError::InvalidControlByte),
            (b"Digest realm=\"ok\r\n\"", AuthError::InvalidControlByte),
            (b"Bearer bad token\x07", AuthError::InvalidControlByte),
            (b"Basic bad!\x7f", AuthError::InvalidControlByte),
            (b"Digest realm=\"unterminated", AuthError::InvalidParam),
            (b"Digest realm=\"abc\\", AuthError::InvalidParam),
            (b"Digest realm=\"0123456789abcdef\\", AuthError::InvalidParam),
        ] {
            assert_eq!(parse_authorization(raw), Err(err));
        }
        assert_eq!(parse_challenges(b"Basic realm=\"ok\", Bearer error=\"x\n\"").collect::<Result<Vec<_>, _>>(), Err(AuthError::InvalidControlByte));
        assert_eq!(parse_challenges(b"Bearer error=\"x\n\"").next(), Some(Err(AuthError::InvalidControlByte)));
        let chs = parse_challenges(b"Negotiate, CustomTok abcDEF0123456789-_~+/==, Basic realm=\"api\", charset=\"UTF-8\", Bearer error=\"invalid_token\", error_description=\"expired token\", Digest realm=\"r\", qop=\"auth, auth-int\", algorithm=SHA-256").collect::<Result<Vec<_>, _>>().unwrap();
        let (AuthPayload::Params(p2), AuthPayload::Params(p3), AuthPayload::Params(p4)) = (chs[2].payload, chs[3].payload, chs[4].payload) else { panic!("expected params") };
        assert_eq!(
            (
                chs.len(),
                chs[0].scheme,
                chs[1].scheme,
                chs[2].scheme,
                chs[3].scheme,
                chs[4].scheme,
                p2.collect::<Result<Vec<_>, _>>().unwrap().len(),
                p3.collect::<Result<Vec<_>, _>>().unwrap().len(),
                p4.collect::<Result<Vec<_>, _>>().unwrap().len()
            ),
            (5, AuthScheme::Other(b"Negotiate"), AuthScheme::Other(b"CustomTok"), AuthScheme::Basic, AuthScheme::Bearer, AuthScheme::Digest, 2, 2, 3)
        );
        assert!(matches!(chs[0].payload, AuthPayload::Empty) && matches!(chs[1].payload, AuthPayload::Token68(b"abcDEF0123456789-_~+/==")));
        let (mut out, mut out2, mut out3, mut tiny) = ([0u8; 256], [0u8; 128], [0u8; 128], [0u8; 10]);
        let (mut sink, mut sink2, mut sink3, mut tsink) = (SliceSink::new(&mut out), SliceSink::new(&mut out2), SliceSink::new(&mut out3), SliceSink::new(&mut tiny));
        let clean_params: &[(&[u8], &[u8])] = &[(b"realm", b"example.com"), (b"qop", b"auth,auth-int"), (b"nonce", b"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v")];
        let n = encode_challenge(AuthScheme::Digest, clean_params, &mut sink).unwrap();
        assert_eq!(&sink.as_slice()[..n], b"Digest realm=\"example.com\", qop=\"auth,auth-int\", nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\"");
        encode_challenge(AuthScheme::Basic, &[(b"realm", b"a\"b\\c")], &mut sink2).unwrap();
        assert_eq!(sink2.as_slice(), b"Basic realm=\"a\\\"b\\\\c\"");
        assert_eq!(
            (encode_challenge(AuthScheme::Basic, &[(b"realm", b"bad\r\n")], &mut sink3), sink3.as_slice().is_empty(), encode_challenge(AuthScheme::Digest, clean_params, &mut tsink), tsink.as_slice().is_empty()),
            (Err(AuthError::InvalidControlByte), true, Err(AuthError::BufferTooSmall), true)
        );
    }
    #[test]
    fn long_path_boundaries_and_invalid_byte_detection() {
        let (cfg, br_cfg) = (SecureConfig::default(), SecureConfig::new().with_allow_browser_target(true));
        for len in [1usize, 2, 15, 16, 17, 31, 32, 33, 62, 63, 64, 65, 127, 128, 129, 256] {
            let mut path = vec![b'a'; len];
            path[0] = b'/';
            if len >= 4 {
                (path[len - 2], path[len - 1]) = (b'-', b'9');
            }
            let (buf, ms, ps, hs) = build_req_with_headers(b"GET", &path, 1, &[(b"Host", b"www.example.com")]);
            assert_eq!(validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), 1, Some(ms)).unwrap(), validate_request_headers_strict(&buf, &hs, &cfg, Some(ps), 1, Some(ms)).unwrap());
            if len >= 2 {
                for &bad_pos in &[1usize, len / 2, len - 1] {
                    let mut bad = path.clone();
                    bad[bad_pos] = b' ';
                    let (bbuf, bms, bps, bhs) = build_req_with_headers(b"GET", &bad, 1, &[(b"Host", b"www.example.com")]);
                    assert_eq!(
                        (validate_preparsed_request_headers(&bbuf, &bhs, &cfg, Some(bps), 1, Some(bms)), validate_request_headers_strict(&bbuf, &bhs, &cfg, Some(bps), 1, Some(bms))),
                        (Err(SecureError::MalformedRequestTarget), Err(SecureError::MalformedRequestTarget))
                    );
                }
            }
            if len >= 65 {
                let (mut pct, mut brp) = (path.clone(), path.clone());
                pct[20..23].copy_from_slice(b"%2F");
                pct[60] = b'?';
                brp[32] = b'|';
                let ((pbuf, pms, pps, phs), (brbuf, brms, brps, brhs)) =
                    (build_req_with_headers(b"GET", &pct, 1, &[(b"Host", b"www.kittyhell.com")]), build_req_with_headers(b"GET", &brp, 1, &[(b"Host", b"www.kittyhell.com")]));
                assert!(
                    validate_preparsed_request_headers(&pbuf, &phs, &cfg, Some(pps), 1, Some(pms)).is_ok()
                        && validate_preparsed_request_headers(&brbuf, &brhs, &cfg, Some(brps), 1, Some(brms)) == Err(SecureError::MalformedRequestTarget)
                        && validate_preparsed_request_headers(&brbuf, &brhs, &br_cfg, Some(brps), 1, Some(brms)).is_ok()
                );
            }
        }
        let (buf, ms, ps, hs) = build_req_with_headers(b"GET", b"//evil.example.com/path/longer/than/16", 1, &[(b"Host", b"www.example.com")]);
        assert_eq!(validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), 1, Some(ms)), Err(SecureError::MalformedRequestTarget));
    }
    #[test]
    fn host_valid_dot_and_length_boundary_edge_cases() {
        for len in 1usize..=35 {
            let valid = vec![b'a'; len];
            assert!(host_valid(&valid), "len={len}");
            let (mut lead, mut trail) = (valid.clone(), valid.clone());
            (lead[0], trail[len - 1]) = (b'.', b'.');
            assert!(!host_valid(&lead) && host_valid(&trail) == (len >= 2));
            if len >= 2 {
                let mut t2 = valid.clone();
                (t2[len - 2], t2[len - 1]) = (b'.', b'.');
                assert!(!host_valid(&t2));
            }
            if len >= 3 {
                let mut d1 = valid.clone();
                d1[len / 2] = b'.';
                assert!(host_valid(&d1));
            }
            if len >= 4 {
                for pos in 1..len - 2 {
                    let mut dbl = valid.clone();
                    (dbl[pos], dbl[pos + 1]) = (b'.', b'.');
                    assert!(!host_valid(&dbl));
                }
            }
        }
        for ok in [b"example.com:".as_slice(), b"example.com:80", b"api-01.example.com:65535", b"127.0.0.1:8080", b"[::1]", b"[2001:db8::1]:8443", b"a.b-c.d", b"WWW.KITTYHELL.COM"] {
            assert!(host_valid(ok));
        }
        for bad in [b"".as_slice(), b".", b"..", b"a..b", b"example.com:abc", b"example.com:65536", b"bad host.com", b"bad/host.com", b"www.ex..ample.com"] {
            assert!(!host_valid(bad));
        }
    }
    #[test]
    fn fused_vs_unfused_request_and_response_parity() {
        let cfg = SecureConfig::default();
        type Case<'a> = (&'a [u8], &'a [u8], u8, &'a [(&'a [u8], &'a [u8])]);
        for &(method, path, ver, hdrs) in &[
            (
                b"GET".as_slice(),
                b"/wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg".as_slice(),
                1u8,
                &[(b"Host".as_slice(), b"www.kittyhell.com".as_slice()), (b"Connection", b"keep-alive"), (b"Accept", b"*/*")][..],
            ),
            (b"POST", b"/api/v1/submit", 1, &[(b"Host", b"api.example.com"), (b"Content-Length", b"42"), (b"Connection", b"close")]),
            (b"POST", b"/upload", 1, &[(b"Host", b"api.example.com"), (b"Transfer-Encoding", b"chunked")]),
            (b"GET", b"/", 1, &[(b"Host", b"example.com"), (b"Upgrade", b"h2c"), (b"HTTP2-Settings", b"AAMAAABkAAQAAP__"), (b"Connection", b"Upgrade, HTTP2-Settings")]),
            (b"POST", b"/expect", 1, &[(b"Host", b"example.com"), (b"Expect", b"100-continue"), (b"Content-Length", b"0")]),
        ] as &[Case<'_>]
        {
            let (buf, ms, ps, hs) = build_req_with_headers(method, path, ver, hdrs);
            let m_pre = validate_preparsed_request_headers(&buf, &hs, &cfg, Some(ps), ver, Some(ms)).unwrap();
            let mut fr = FramingState::new(&cfg);
            fr.headers_no_underscores(&buf, &hs, ver);
            assert_eq!((m_pre, m_pre), (validate_request_headers_strict(&buf, &hs, &cfg, Some(ps), ver, Some(ms)).unwrap(), fr.finish(&buf, Some(ms), Some(ps), ver, None).unwrap()));
            if let Some((hp, cl_val, 0, fl)) = FramingState::_scan_fused_fast::<false>(&buf, &hs, ver, 0, &cfg) {
                assert_eq!(((fl & 4 != 0).then_some(cl_val), fl & 8 != 0, (fl & 16 != 0).then_some(Span { off: hp as u32, len: (hp >> 32) as u32 })), (m_pre.content_length, m_pre.is_chunked, m_pre.host));
            }
        }
        let (rbuf, _, _, rhs) = build_req_with_headers(b"HTTP/1.1", b"200", 1, &[(b"Content-Length", b"128"), (b"Connection", b"keep-alive")]);
        assert_eq!(
            (
                validate_preparsed_response_headers(&rbuf, &rhs, &cfg, 1, Some(200)).unwrap().content_length,
                validate_preparsed_response_headers(&rbuf, &rhs, &cfg, 1, Some(204)),
                FramingState::_scan_fused_fast::<true>(&rbuf, &rhs, 1, 204, &cfg)
            ),
            (Some(128), Err(SecureError::UnexpectedBody), None)
        );
        let (_, cl_200, _, fl_200) = FramingState::_scan_fused_fast::<true>(&rbuf, &rhs, 1, 200, &cfg).unwrap();
        assert_eq!((fl_200 & 4 != 0, cl_200), (true, 128));
        let ((dup_h, ms, ps, hs), (cl_te, ms2, ps2, hs2)) = (
            build_req_with_headers(b"GET", b"/", 1, &[(b"Host", b"a.com"), (b"Host", b"b.com")]),
            build_req_with_headers(b"POST", b"/", 1, &[(b"Host", b"a.com"), (b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")]),
        );
        assert_eq!(
            (
                validate_preparsed_request_headers(&dup_h, &hs, &cfg, Some(ps), 1, Some(ms)),
                FramingState::_scan_fused_fast::<false>(&dup_h, &hs, 1, 0, &cfg),
                validate_preparsed_request_headers(&cl_te, &hs2, &cfg, Some(ps2), 1, Some(ms2)),
                FramingState::_scan_fused_fast::<false>(&cl_te, &hs2, 1, 0, &cfg)
            ),
            (Err(SecureError::DuplicateHost), None, Err(SecureError::ContentLengthAndTransferEncoding), None)
        );
    }
    #[test]
    fn validate_fast_long_names_hosts_queries_and_bulk_ctl_guards() {
        let parse_raw = |raw: &[u8]| {
            let line_end = raw.windows(2).position(|w| w == b"\r\n").unwrap();
            let sp1 = raw[..line_end].iter().position(|&b| b == b' ').unwrap();
            let sp2 = sp1 + 1 + raw[sp1 + 1..line_end].iter().position(|&b| b == b' ').unwrap();
            let (mut pos, mut hdrs) = (line_end + 2, Vec::new());
            while pos < raw.len() && &raw[pos..pos + 2] != b"\r\n" {
                let eol = pos + raw[pos..].windows(2).position(|w| w == b"\r\n").unwrap();
                let colon = pos + raw[pos..eol].iter().position(|&b| b == b':').unwrap();
                let mut vs = colon + 1;
                while vs < eol && raw[vs] == b' ' {
                    vs += 1;
                }
                hdrs.push(Header { name: Span { off: pos as u32, len: (colon - pos) as u32 }, value: Span { off: vs as u32, len: (eol - vs) as u32 } });
                pos = eol + 2;
            }
            (Span { off: 0, len: sp1 as u32 }, Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 }, hdrs)
        };
        let cfg = SecureConfig::default();
        let raw = b"GET /a?b=1 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nUpgrade-Insecure-Requests: 1\r\nAccess-Control-Request-Headers: content-type\r\n\r\n";
        let (m, p, hs) = parse_raw(raw);
        let meta1 = validate_request_headers_strict(raw, &hs, &cfg, Some(p), 1, Some(m)).unwrap();
        assert_eq!((meta1, meta1.host.unwrap().as_slice(raw)), (validate_preparsed_request_headers(raw, &hs, &cfg, Some(p), 1, Some(m)).unwrap(), b"[2001:db8::1]:8443".as_slice()));
        let te_raw = b"POST /upload HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (m, p, hs) = parse_raw(te_raw);
        assert!(validate_request_headers_strict(te_raw, &hs, &cfg, Some(p), 1, Some(m)).unwrap().is_chunked);
        let cl_te_raw = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (m, p, hs) = parse_raw(cl_te_raw);
        assert_eq!(validate_request_headers_strict(cl_te_raw, &hs, &cfg, Some(p), 1, Some(m)), Err(SecureError::ContentLengthAndTransferEncoding));
        for bad_byte in [0x00u8, 0x07, b'\r', b'\n', 0x7F] {
            let mut bad = b"GET /ok HTTP/1.1\r\nHost: example.com\r\nX-Test: abcdXefgh\r\n\r\n".to_vec();
            let x_pos = bad.windows(9).position(|w| w == b"abcdXefgh").unwrap() + 4;
            bad[x_pos] = bad_byte;
            let hs = [Header { name: Span { off: 18, len: 4 }, value: Span { off: 24, len: 11 } }, Header { name: Span { off: 37, len: 6 }, value: Span { off: 45, len: 9 } }];
            assert_eq!(validate_request_headers_strict(&bad, &hs, &cfg, Some(Span { off: 4, len: 3 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::MalformedHeaderValue));
        }
        // FramingState::crlf_ok tracks bare LF vs strict CRLF
        let mut fs_ok = FramingState::new(&cfg);
        assert!(fs_ok.crlf_ok());
        fs_ok.record_crlf(true);
        assert!(fs_ok.crlf_ok());
        fs_ok.record_crlf(false);
        assert!(!fs_ok.crlf_ok());
    }
    #[test]
    fn insight_ad60d4d4_robustness_guards() {
        use marbhttp_header_secure::{
            cookie::{parse_set_cookie, parse_set_cookie_strict, CookieError, SetCookie},
            forwarded::{parse_x_forwarded_host, ForwardedError},
        };
        for &(raw, exp_host, exp_port) in
            &[(b" example.com".as_slice(), b"example.com".as_slice(), None), (b" \t edge.example.com:8443 \t", b"edge.example.com", Some(8443)), (b"\t[2001:db8::1]:443 ", b"[2001:db8::1]", Some(443))]
        {
            let auth = parse_x_forwarded_host(raw).unwrap();
            assert_eq!((auth.host_slice(raw), auth.port()), (exp_host, exp_port));
        }
        assert_eq!((parse_x_forwarded_host(b"   "), parse_x_forwarded_host(b" example.com: ")), (Err(ForwardedError::Empty), Err(ForwardedError::InvalidHost)));
        let mut raw = Vec::from(b"GET / HTTP/1.1\r\nHost: example.com\r\n".as_slice());
        let mut hdrs = vec![Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }];
        for i in 0..64 {
            let ns = raw.len() as u32;
            if i == 63 {
                raw.extend_from_slice(b"Connection: custom\r\n");
                hdrs.push(Header { name: Span { off: ns, len: 10 }, value: Span { off: ns + 12, len: 6 } });
            } else {
                raw.extend_from_slice(format!("X-H-{i:02}: ok\r\n").as_bytes());
                hdrs.push(Header { name: Span { off: ns, len: 6 }, value: Span { off: ns + 8, len: 2 } });
            }
        }
        raw.extend_from_slice(b"\r\n");
        let cfg = SecureConfig::default();
        assert_eq!((FramingState::_scan_fused_fast::<false>(&raw, &hdrs, 1, 0, &cfg), FramingState::_scan_fused_fast::<true>(&raw, &hdrs, 1, 200, &cfg)), (None, None));
        assert!(FramingState::_scan_fused_fast::<false>(&raw, &hdrs[..64], 1, 0, &cfg).is_some());
        assert!(
            parse_set_cookie_strict(b"__Host-sid=abc; Path=/; Secure; HttpOnly").is_ok()
                && SetCookie::parse_strict(b"__Secure-tok=1; Secure; SameSite=None").is_ok()
                && parse_set_cookie(b"__Host-sid=abc; Path=/").is_ok()
        );
        assert_eq!(
            (parse_set_cookie_strict(b"__Host-sid=abc; Path=/"), SetCookie::parse_strict(b"__Secure-tok=1"), parse_set_cookie_strict(b"sid=1; SameSite=None")),
            (Err(CookieError::InsecurePrefix), Err(CookieError::InsecurePrefix), Err(CookieError::SameSiteNoneWithoutSecure))
        );
    }
    #[test]
    fn dynamic_arena_try_evict_to_and_codec_helpers() {
        use marbhttp_header_secure::binary_http::{eq_bytes_swar, next_intmap_seed, split_prefixed_string};
        #[cfg(feature = "alloc")]
        {
            let mut arena = marbhttp_header_secure::binary_http::DynamicArena::<u32>::new(256);
            arena.insert(b"k1", b"v1", 1, false).unwrap();
            arena.insert(b"k2", b"v2", 0, false).unwrap();
            assert_eq!((arena.try_evict_to::<()>(0, |_abs, &rc| Ok(rc == 0)), arena.len()), (Ok(false), 2));
            assert_eq!((arena.try_evict_to::<&str>(0, |_abs, _| Err("pinned")), arena.len()), (Err("pinned"), 2));
            *arena.meta_mut_absolute(0).unwrap() = 0;
            assert_eq!((arena.try_evict_to::<()>(0, |_abs, &rc| Ok(rc == 0)), arena.is_empty()), (Ok(true), true));
        }
        assert!(eq_bytes_swar(b"abcdefgh1234", b"abcdefgh1234") && !eq_bytes_swar(b"abcdefgh1234", b"abcdefgh1235") && eq_bytes_swar(b"abcd", b"abcd") && !eq_bytes_swar(b"ab", b"ac"));
        assert_eq!(split_prefixed_string(&[3, b'a', b'b', b'c'], 7, 0x80).unwrap(), (b"abc".as_slice(), 4, false));
        assert_ne!(next_intmap_seed(), next_intmap_seed());
    }
    #[test]
    fn forbidden_trailers_perfect_hash_completeness() {
        use marbhttp_header_secure::is_forbidden_trailer_name;
        for &name in &[
            b"te".as_slice(),
            b"Age",
            b"VIA",
            b"date",
            b"host",
            b"vary",
            b"range",
            b"cookie",
            b"expect",
            b"pragma",
            b"expires",
            b"trailer",
            b"upgrade",
            b"warning",
            b"if-match",
            b"if-range",
            b"location",
            b"forwarded",
            b"connection",
            b"keep-alive",
            b"set-cookie",
            b"retry-after",
            b"content-type",
            b"max-forwards",
            b"authorization",
            b"cache-control",
            b"content-range",
            b"if-none-match",
            b"content-length",
            b"http2-settings",
            b"content-encoding",
            b"content-location",
            b"proxy-connection",
            b"www-authenticate",
            b"if-modified-since",
            b"transfer-encoding",
            b"proxy-authenticate",
            b"authentication-info",
            b"if-unmodified-since",
            b"proxy-authorization",
            b"proxy-authentication-info",
        ] {
            assert!(is_forbidden_trailer_name(name), "expected forbidden: {:?}", core::str::from_utf8(name));
        }
        assert!(!is_forbidden_trailer_name(b"x-checksum") && !is_forbidden_trailer_name(b"grpc-status"));
    }
    #[test]
    fn host_valid_15_16_17_31_32_boundaries() {
        assert!(
            host_valid(b"a.b.c.d.e.f.com")
                && host_valid(b"ab.b.c.d.e.f.com")
                && !host_valid(b"abcdefg..ijklmno")
                && !host_valid(b"abcdef..hijklmno")
                && host_valid(b"abc.def.ghi.jkl.m")
                && host_valid(b"sub.domain.example.com.org.net1")
                && host_valid(b"sub.domain.example.com.org.net12")
        );
        for len in 17usize..=32 {
            let mut h = vec![b'a'; len];
            assert!(host_valid(&h), "all-alpha len={len}");
            for pos in 1..len - 2 {
                h.fill(b'a');
                (h[pos], h[pos + 1]) = (b'.', b'.');
                assert!(!host_valid(&h));
            }
            h.fill(b'a');
            (h[len - 2], h[len - 1]) = (b'.', b'9');
            assert!(!host_valid(&h));
        }
    }
    #[test]
    fn short_1_3_byte_header_names_and_vary_origin_validation() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nTe: trailers\r\nAge: 10\r\nVia: 1.1 p\r\nX: 1\r\nVary: Accept-Encoding\r\nOrigin: https://example.com\r\n\r\n";
        let hdrs = [
            Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } },
            Header { name: Span { off: 35, len: 2 }, value: Span { off: 39, len: 8 } },
            Header { name: Span { off: 49, len: 3 }, value: Span { off: 54, len: 2 } },
            Header { name: Span { off: 58, len: 3 }, value: Span { off: 63, len: 5 } },
            Header { name: Span { off: 70, len: 1 }, value: Span { off: 73, len: 1 } },
            Header { name: Span { off: 76, len: 4 }, value: Span { off: 82, len: 15 } },
            Header { name: Span { off: 99, len: 6 }, value: Span { off: 107, len: 19 } },
        ];
        let cfg = SecureConfig::new();
        assert_eq!(validate_request_headers_strict(raw, &hdrs, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap().host.unwrap().as_slice(raw), b"example.com");
        let bad = b"GET / HTTP/1.1\r\nHost: example.com\r\nX_1: 1\r\n\r\n";
        let bad_hdrs = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } }, Header { name: Span { off: 35, len: 3 }, value: Span { off: 40, len: 1 } }];
        assert_eq!(validate_request_headers_strict(bad, &bad_hdrs, &cfg, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::UnderscoreInHeaderName));
    }
    #[test]
    fn huffman_late_slow_symbol_resume_slice() {
        use marbhttp_header_secure::huffman::{huffman_decode_into_slice_checked, huffman_encode_into_slice, HuffmanError, HUFF_FLAG_CLEAN_VALUE};
        for prefix_len in [0usize, 1, 7, 16, 64, 180] {
            let mut plain = vec![b'a'; prefix_len];
            plain.extend_from_slice(b"~{tail}\\end");
            let mut enc = vec![0u8; plain.len() * 4 + 16];
            let elen = huffman_encode_into_slice(&plain, &mut enc).unwrap();
            let mut out = vec![0u8; plain.len()];
            let (n, fl) = huffman_decode_into_slice_checked(&enc[..elen], &mut out).unwrap();
            assert_eq!((n, &out[..n], fl & HUFF_FLAG_CLEAN_VALUE), (plain.len(), plain.as_slice(), HUFF_FLAG_CLEAN_VALUE));
            let mut tiny = vec![0u8; plain.len() - 1];
            assert_eq!(huffman_decode_into_slice_checked(&enc[..elen], &mut tiny), Err(HuffmanError::OutputTooLarge));
        }
    }
    #[test]
    fn content_disposition_name_quoted_unescape_and_hash_derives() {
        use core::hash::{Hash, Hasher};
        use marbhttp_header_secure::content_disposition::{parse_content_disposition, ContentDisposition, DispositionType, ExtValue};
        use marbhttp_header_secure::SliceSink;
        use std::collections::hash_map::DefaultHasher;

        // Quoted name with escaped quote and backslash does not double-escape on re-encode
        let raw = br#"form-data; name="a\"b\\c"; filename="d\"e.txt""#;
        let cd = parse_content_disposition(raw).unwrap();
        assert_eq!(cd.name, Some(br#"a\"b\\c"#.as_slice()));
        assert!(cd.name_quoted);
        assert_eq!(cd.filename, Some(br#"d\"e.txt"#.as_slice()));
        assert!(cd.filename_quoted);

        let mut ubuf = [0u8; 32];
        let mut usink = SliceSink::new(&mut ubuf);
        assert_eq!(cd.unescape_name(&mut usink).unwrap(), Some(5));
        assert_eq!(usink.as_slice(), b"a\"b\\c");
        usink.clear();
        assert_eq!(cd.unescape_filename(&mut usink).unwrap(), Some(7));
        assert_eq!(usink.as_slice(), b"d\"e.txt");

        let mut out = [0u8; 128];
        let mut sink = SliceSink::new(&mut out);
        cd.encode(&mut sink).unwrap();
        assert_eq!(sink.as_slice(), raw);

        // Manually constructed unquoted name with special chars is escaped on encode
        let manual = ContentDisposition { kind: DispositionType::FormData, name: Some(b"x\"y\\z"), name_quoted: false, filename: Some(b"f\"g.txt"), filename_quoted: false, filename_ext: None };
        let mut out2 = [0u8; 128];
        let mut sink2 = SliceSink::new(&mut out2);
        manual.encode(&mut sink2).unwrap();
        assert_eq!(sink2.as_slice(), br#"form-data; name="x\"y\\z"; filename="f\"g.txt""#);
        usink.clear();
        assert_eq!(manual.unescape_name(&mut usink).unwrap(), Some(5));
        assert_eq!(usink.as_slice(), b"x\"y\\z");

        // name_quoted: true rejects unescaped quote and control bytes
        for &(bad_name, err) in &[
            (b"a\"b".as_slice(), marbhttp_header_secure::content_disposition::DispositionError::InvalidQuotedString),
            (b"a\rb", marbhttp_header_secure::content_disposition::DispositionError::ControlChar),
            (b"a\\", marbhttp_header_secure::content_disposition::DispositionError::InvalidQuotedString),
        ] {
            let bad = ContentDisposition { kind: DispositionType::FormData, name: Some(bad_name), name_quoted: true, filename: None, filename_quoted: false, filename_ext: None };
            let mut sink_err = SliceSink::new(&mut out2);
            assert_eq!(bad.encode(&mut sink_err), Err(err));
        }

        // Hash derives on SecureConfig, DispositionType, ExtValue, ContentDisposition
        fn hash_of<T: Hash>(v: &T) -> u64 {
            let mut h = DefaultHasher::new();
            v.hash(&mut h);
            h.finish()
        }
        assert_eq!(hash_of(&SecureConfig::new()), hash_of(&SecureConfig::new()));
        assert_ne!(hash_of(&SecureConfig::new()), hash_of(&SecureConfig::new().with_require_authority_or_host(true)));
        assert_eq!(hash_of(&DispositionType::FormData), hash_of(&DispositionType::FormData));
        let ext = ExtValue { charset: b"UTF-8", language: Some(b"en"), value: b"a%20b" };
        assert_eq!(hash_of(&ext), hash_of(&ext));
        assert_eq!(hash_of(&cd), hash_of(&parse_content_disposition(raw).unwrap()));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn typed_header_bridge_proxy_mutators_and_http10_encoding() {
        use marbhttp_header_secure::{
            content_disposition::{ContentDisposition, DispositionType},
            cookie::SetCookie,
            cors::{AccessControlAllowOrigin, Origin},
            encode_http1_request_head_map_version, encode_http1_request_head_version, encode_http1_response_head_map_version, encode_http1_response_head_version, ByteSink, ExtensiblePriority, Header, HeaderIndex,
            HeaderMap, Http1EncodeError, KnownHeader, ParseError, RequestHead, ResponseHead, SecureConfig, SecureError, SinkOverflow, Span, StrictTransportSecurity, TypedHeader, TypedHeaderName, TypedInsertError,
        };

        // Custom TypedHeader implementation using TypedHeaderName::Custom.
        #[derive(Debug, PartialEq, Eq)]
        struct XTraceId<'a>(&'a [u8]);
        impl<'a> TypedHeader<'a> for XTraceId<'a> {
            type DecodeError = SecureError;
            type EncodeError = SinkOverflow;
            const NAME: TypedHeaderName = TypedHeaderName::Custom(b"x-trace-id");
            fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> {
                if value.is_empty() {
                    Err(SecureError::Parse(ParseError::Invalid))
                } else {
                    Ok(Self(value))
                }
            }
            fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> {
                out.try_extend_from_slice(self.0)?;
                Ok(self.0.len())
            }
        }

        // HeaderMap typed accessors (Known + Custom + multi-value).
        let mut map = HeaderMap::new();
        let hsts = StrictTransportSecurity { max_age: 31_536_000, include_sub_domains: true, preload: false };
        assert_eq!(map.typed_insert(&hsts), Ok(false));
        assert_eq!(map.typed_insert(&hsts), Ok(true));
        assert_eq!(map.typed_get::<StrictTransportSecurity>(), Some(Ok(hsts)));
        assert_eq!(map.typed_try_get::<StrictTransportSecurity>(), Ok(Some(hsts)));
        assert_eq!(map.typed_try_get::<ExtensiblePriority>(), Ok(None));
        let prio = ExtensiblePriority { urgency: 1, incremental: true };
        assert_eq!(map.typed_insert(&prio), Ok(false));
        assert_eq!(map.typed_get::<ExtensiblePriority>(), Some(Ok(prio)));
        assert_eq!(map.typed_insert(&XTraceId(b"abc-123")), Ok(false));
        assert_eq!(map.typed_get::<XTraceId<'_>>(), Some(Ok(XTraceId(b"abc-123"))));
        let c1 = SetCookie::parse(b"a=1; Secure").unwrap();
        let c2 = SetCookie::parse(b"b=2; HttpOnly").unwrap();
        assert_eq!(map.typed_append(&c1), Ok(()));
        assert_eq!(map.typed_append(&c2), Ok(()));
        let cookies: Vec<_> = map.typed_get_all::<SetCookie<'_>>().collect();
        assert_eq!(cookies, vec![Ok(c1), Ok(c2)]);
        let bad_origin = Origin::Tuple { scheme: b"https", host: b"bad\r\nhost", port: None, host_kind: marbhttp_header_secure::uri::HostKind::RegName };
        assert!(matches!(map.typed_insert(&bad_origin), Err(TypedInsertError::Encode(_))));

        // HeaderIndex typed accessors (Known + Custom).
        let raw_buf = b"strict-transport-securitymax-age=600x-trace-idtrace-99set-cookiek=1set-cookiek=2";
        let hdrs = [
            Header { name: Span { off: 0, len: 25 }, value: Span { off: 25, len: 11 } },
            Header { name: Span { off: 36, len: 10 }, value: Span { off: 46, len: 8 } },
            Header { name: Span { off: 54, len: 10 }, value: Span { off: 64, len: 3 } },
            Header { name: Span { off: 67, len: 10 }, value: Span { off: 77, len: 3 } },
        ];
        let idx = HeaderIndex::from_headers(raw_buf, &hdrs);
        assert_eq!(idx.typed_try_get::<StrictTransportSecurity>(raw_buf, &hdrs), Ok(Some(StrictTransportSecurity { max_age: 600, include_sub_domains: false, preload: false })));
        assert_eq!(idx.typed_try_get::<XTraceId<'_>>(raw_buf, &hdrs), Ok(Some(XTraceId(b"trace-99"))));
        assert_eq!(idx.typed_get_all::<SetCookie<'_>>(raw_buf, &hdrs).count(), 2);

        // RequestHead / ResponseHead builders, proxy mutators (atomic on error), typed_header, and HTTP/1.0 + 1.1 encoding.
        let cfg = SecureConfig::new().with_max_headers(8);
        let mut req = RequestHead::new_with_config(b"GET", b"/v1/items", &cfg).unwrap();
        assert_eq!(req.version(), 1);
        assert_eq!(req.set_version(0), Ok(()));
        assert_eq!(req.version(), 0);
        assert_eq!(req.set_version(2), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(req.version(), 0);
        assert_eq!(req.set_method(b"POST", &cfg), Ok(()));
        assert_eq!(req.set_method(b"BAD METHOD", &cfg), Err(SecureError::UnknownMethod));
        assert_eq!(req.method(), b"POST");
        assert_eq!(req.set_target(b"/v2/items?x=1", &cfg), Ok(()));
        assert_eq!(req.set_target(b"/bad\r\npath", &cfg), Err(SecureError::MalformedRequestTarget));
        assert_eq!(req.target(), b"/v2/items?x=1");
        req = req.header(KnownHeader::Host, b"api.example.com").unwrap().typed_header(&XTraceId(b"t1")).unwrap().append_typed_header(&XTraceId(b"t2")).unwrap();
        let mut wire = Vec::new();
        req.encode_http1(&cfg, &mut wire).unwrap();
        assert!(wire.starts_with(b"POST /v2/items?x=1 HTTP/1.0\r\n"));

        // from_parsed round-trip for RequestHead and ResponseHead.
        let parsed_raw = b"GET/okhostexample.comcontent-typetext/plain";
        let req_hdrs = [Header { name: Span { off: 6, len: 4 }, value: Span { off: 10, len: 11 } }];
        let resp_hdrs = [Header { name: Span { off: 21, len: 12 }, value: Span { off: 33, len: 10 } }];
        let req_from = RequestHead::from_parsed(parsed_raw, Span { off: 0, len: 3 }, Span { off: 3, len: 3 }, 0, &req_hdrs, &cfg).unwrap();
        assert_eq!((req_from.method(), req_from.target(), req_from.version()), (b"GET".as_slice(), b"/ok".as_slice(), 0));
        let mut resp = ResponseHead::from_parsed(parsed_raw, 0, 200, &resp_hdrs).unwrap();
        assert_eq!((resp.status(), resp.version()), (200, 0));
        assert_eq!(resp.set_status(201), Ok(()));
        assert_eq!(resp.set_status(99), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(resp.status(), 201);
        let cd = ContentDisposition { kind: DispositionType::Inline, name: None, name_quoted: false, filename: Some(b"a.txt"), filename_quoted: false, filename_ext: None };
        resp = resp.typed_header(&AccessControlAllowOrigin::Any).unwrap().typed_header(&cd).unwrap().with_version(0).unwrap();
        let mut rwire = Vec::new();
        resp.encode_http1(&cfg, &mut rwire).unwrap();
        assert!(rwire.starts_with(b"HTTP/1.0 201 Created\r\n"));

        // Low-level version-parameterized encoders (HTTP/1.0, HTTP/1.1, invalid version).
        let mut out = Vec::new();
        encode_http1_request_head_version(b"GET", b"/", 0, &[(b"host", b"example.com")], &cfg, &mut out).unwrap();
        assert_eq!(out, b"GET / HTTP/1.0\r\nhost: example.com\r\n\r\n");
        out.clear();
        assert_eq!(encode_http1_request_head_version(b"GET", b"/", 2, &[(b"host", b"example.com")], &cfg, &mut out), Err(Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid))));
        assert!(out.is_empty());
        encode_http1_response_head_version(0, 200, &[], &cfg, &mut out).unwrap();
        assert_eq!(out, b"HTTP/1.0 200 OK\r\n\r\n");
        out.clear();
        assert_eq!(encode_http1_response_head_version(9, 200, &[], &cfg, &mut out), Err(Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid))));
        encode_http1_request_head_map_version(b"GET", b"/", 0, req_from.headers(), &cfg, &mut out).unwrap();
        assert_eq!(out, b"GET / HTTP/1.0\r\nhost: example.com\r\n\r\n");
        out.clear();
        encode_http1_response_head_map_version(0, 204, resp.headers(), &cfg, &mut out).unwrap();
        assert!(out.starts_with(b"HTTP/1.0 204 No Content\r\n"));
    }

    #[test]
    fn known_header_forbidden_trailer_mask_matches_byte_validator() {
        use marbhttp_header_secure::{is_forbidden_trailer_known, is_forbidden_trailer_name, KnownHeader};
        for kh in KnownHeader::ALL {
            let expected = is_forbidden_trailer_name(kh.as_bytes());
            assert_eq!(kh.is_forbidden_trailer(), expected, "KnownHeader::is_forbidden_trailer mismatch for {:?}", kh);
            assert_eq!(is_forbidden_trailer_known(kh), expected, "is_forbidden_trailer_known mismatch for {:?}", kh);
        }
        assert!(KnownHeader::Host.is_forbidden_trailer());
        assert!(KnownHeader::ContentLength.is_forbidden_trailer());
        assert!(KnownHeader::TransferEncoding.is_forbidden_trailer());
        assert!(KnownHeader::Authorization.is_forbidden_trailer());
        assert!(KnownHeader::ContentType.is_forbidden_trailer());
        assert!(KnownHeader::Trailer.is_forbidden_trailer());
        assert!(!KnownHeader::ETag.is_forbidden_trailer());
        assert!(!KnownHeader::UserAgent.is_forbidden_trailer());
        assert!(!KnownHeader::ContentDisposition.is_forbidden_trailer());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn ext_value_batched_utf8_chunk_boundaries_and_errors() {
        use marbhttp_header_secure::content_disposition::{DispositionError, ExtValue};
        // Prefix with `%61` so decoding enters the 64-byte `pct` batch buffer and
        // 2/3/4-byte UTF-8 sequences genuinely straddle the 64-byte chunk boundary.
        for prefix_len in 59..=65 {
            let prefix = "a".repeat(prefix_len);
            for (pct, ch) in [("%C3%A9", "é"), ("%E2%82%AC", "€"), ("%F0%9F%98%80", "😀")] {
                let val = format!("%61{prefix}{pct}tail");
                let ext = ExtValue { charset: b"UTF-8", language: None, value: val.as_bytes() };
                let mut out = Vec::new();
                let n = ext.decode(&mut out).unwrap();
                let expected = format!("a{prefix}{ch}tail").into_bytes();
                assert_eq!(n, expected.len());
                assert_eq!(out, expected);
            }
        }

        // Truncated UTF-8 sequence at EOF right at/past the 64-byte boundary.
        for prefix_len in [0, 61, 62, 63] {
            let prefix = "b".repeat(prefix_len);
            let val = format!("%62{prefix}%E2%82");
            let ext = ExtValue { charset: b"UTF-8", language: None, value: val.as_bytes() };
            let mut out = Vec::new();
            assert_eq!(ext.decode(&mut out), Err(DispositionError::InvalidUtf8));
            assert!(out.is_empty());
        }

        // Invalid UTF-8 continuation split across the 64-byte boundary.
        let val = format!("%63{}%E2%82%28tail", "c".repeat(62));
        let ext = ExtValue { charset: b"UTF-8", language: None, value: val.as_bytes() };
        let mut out = Vec::new();
        assert_eq!(ext.decode(&mut out), Err(DispositionError::InvalidUtf8));
        assert!(out.is_empty());

        // Control bytes rejected even past the first 64-byte batch (and atomic rollback).
        for ctl in ["%00", "%0D", "%0A", "%7F"] {
            let val = format!("%64{}{ctl}x", "d".repeat(65));
            let ext = ExtValue { charset: b"UTF-8", language: None, value: val.as_bytes() };
            let mut out = Vec::new();
            assert_eq!(ext.decode(&mut out), Err(DispositionError::ControlChar));
            assert!(out.is_empty());
        }

        // Non-UTF-8 charset (ISO-8859-1) spanning >64 bytes decodes raw bytes without UTF-8 validation.
        let val = format!("%65{}%E9%FF", "e".repeat(65));
        let ext = ExtValue { charset: b"ISO-8859-1", language: None, value: val.as_bytes() };
        let mut out = Vec::new();
        ext.decode(&mut out).unwrap();
        let mut expected = vec![b'e'; 66];
        expected.extend_from_slice(&[0xE9, 0xFF]);
        assert_eq!(out, expected);
    }

    #[test]
    fn extensible_priority_merge_ignores_out_of_range_and_wrong_type() {
        use marbhttp_header_secure::ExtensiblePriority;
        let mut p = ExtensiblePriority { urgency: 1, incremental: true };
        // Out-of-range urgency and wrong-type incremental must be ignored per RFC 9218 §4.
        assert!(p.merge(b"u=99").is_some());
        assert_eq!(p, ExtensiblePriority { urgency: 1, incremental: true });
        assert!(p.merge(b"u=-1").is_some());
        assert_eq!(p, ExtensiblePriority { urgency: 1, incremental: true });
        assert!(p.merge(b"i=123").is_some());
        assert_eq!(p, ExtensiblePriority { urgency: 1, incremental: true });
        assert!(p.merge(b"u=\"bad\", i=42").is_some());
        assert_eq!(p, ExtensiblePriority { urgency: 1, incremental: true });

        // Mixed valid + invalid members: valid member applies, invalid member is ignored.
        assert!(p.merge(b"u=5, i=123").is_some());
        assert_eq!(p, ExtensiblePriority { urgency: 5, incremental: true });
        assert!(p.merge(b"u=99, i=?0").is_some());
        assert_eq!(p, ExtensiblePriority { urgency: 5, incremental: false });

        // Malformed SFV still returns None and leaves p unchanged.
        assert!(p.merge(b"u==1").is_none());
        assert_eq!(p, ExtensiblePriority { urgency: 5, incremental: false });
    }

    #[test]
    fn shared_varint_capsule_and_fast_hash_8byte_dispersion() {
        use marbhttp_header_secure::{
            binary_http::fast_hash_slice,
            capsule::{decode_raw_capsule, encode_raw_capsule_header, encode_raw_capsule_parts, CapsuleCodecError, CAPSULE_TYPE_DATAGRAM},
            varint::{decode_varint, encode_varint, varint_len, VarIntError, MAX_VARINT},
            SliceSink,
        };

        // 1. VarInt boundary round-trips (1, 2, 4, 8 byte encodings) + overflow & incomplete errors.
        for &(v, expected_len) in &[(0u64, 1usize), (63, 1), (64, 2), (16_383, 2), (16_384, 4), (1_073_741_823, 4), (1_073_741_824, 8), (MAX_VARINT, 8)] {
            assert_eq!(varint_len(v), Some(expected_len));
            let mut buf = [0u8; 8];
            let n = encode_varint(v, &mut buf).unwrap();
            assert_eq!(n, expected_len);
            let (dec, consumed) = decode_varint(&buf[..n]).unwrap();
            assert_eq!((dec, consumed), (v, expected_len));
            if n > 1 {
                assert_eq!(decode_varint(&buf[..n - 1]), Err(VarIntError::Incomplete));
            }
        }
        assert_eq!(varint_len(MAX_VARINT + 1), None);
        let mut buf = [0u8; 8];
        assert_eq!(encode_varint(MAX_VARINT + 1, &mut buf), Err(VarIntError::Overflow));
        assert_eq!(decode_varint(&[]), Err(VarIntError::Incomplete));

        // 2. Shared RFC 9297 raw capsule encode/decode + RawCapsuleReader streaming & limits.
        let mut hdr = [0u8; 16];
        let hlen = encode_raw_capsule_header(CAPSULE_TYPE_DATAGRAM, 5, &mut hdr).unwrap();
        assert_eq!(&hdr[..hlen], &[0x00, 0x05]);
        let mut wire_buf = [0u8; 32];
        let mut sink = SliceSink::new(&mut wire_buf);
        let total = encode_raw_capsule_parts(0x1234, b"", b"hello", &mut sink).unwrap();
        let wire = sink.as_slice();
        assert_eq!(total, wire.len());
        let (ty, payload, consumed) = decode_raw_capsule(wire, 64).unwrap();
        assert_eq!((ty, payload, consumed), (0x1234, b"hello".as_slice(), wire.len()));
        assert_eq!(decode_raw_capsule(wire, 4), Err(CapsuleCodecError::TooLarge));

        #[cfg(feature = "alloc")]
        {
            use marbhttp_header_secure::capsule::RawCapsuleReader;
            let mut rdr = RawCapsuleReader::new(64);
            let mut got = Vec::new();
            for &b in wire {
                rdr.feed(
                    &[b],
                    |e| e,
                    |t, p| {
                        got.push((t, p.to_vec()));
                        Ok(())
                    },
                )
                .unwrap();
            }
            rdr.finish().unwrap();
            assert_eq!(got, vec![(0x1234, b"hello".to_vec())]);

            let mut trunc = RawCapsuleReader::new(64);
            trunc.feed(&wire[..wire.len() - 1], |e| e, |_, _| Ok(())).unwrap();
            assert_eq!(trunc.finish(), Err(CapsuleCodecError::Incomplete));
        }

        // 3. 8-byte fast_hash_slice must not self-cancel to 0.
        let mut hashes = std::collections::HashSet::new();
        for i in 0..32u8 {
            let s = format!("x-hdr-{i:02}");
            assert_eq!(s.len(), 8);
            let h = fast_hash_slice(s.as_bytes());
            assert_ne!(h, 0, "8-byte slice {s} hashed to 0");
            hashes.insert(h);
        }
        assert_eq!(hashes.len(), 32, "expected 32 distinct hashes for 32 distinct 8-byte strings");
        assert_ne!(fast_hash_slice(b"location"), 0);
        assert_ne!(fast_hash_slice(b"if-match"), 0);
        assert_ne!(fast_hash_slice(b"location"), fast_hash_slice(b"if-match"));
    }

    #[test]
    fn priority_staged_merge_unescape_arena_bhttp_and_nostd_content_range() {
        use marbhttp_header_secure::{
            auth::unescape_quoted as auth_unescape,
            binary_http::{expected_response_body_len, response_framing, Framing, RequestMethod},
            forwarded::unescape_quoted as fwd_unescape,
            range::{format_content_range, format_unsatisfied_content_range, parse_content_range, ContentRange, RangeError, ResolvedByteRange},
            ExtensiblePriority, SliceSink, TypedHeader,
        };

        // 1. ExtensiblePriority::merge staged RFC 9651 duplicate parameter semantics:
        // duplicate `u=99` (out-of-range) / `u=bad_token` (wrong type) supersedes earlier `u=1`
        // without corrupting prior `p.urgency`; syntax error leaves `p` untouched.
        let mut p = ExtensiblePriority::new(2, true);
        assert_eq!(p.merge(b"u=1, u=99"), Some(()));
        assert_eq!(p, ExtensiblePriority::new(2, true));
        assert_eq!(p.merge(b"u=0, i=?0, u=5"), Some(()));
        assert_eq!(p, ExtensiblePriority::new(5, false));
        assert_eq!(p.merge(b"u=1, u=wrong_type"), Some(()));
        assert_eq!(p, ExtensiblePriority::new(5, false));
        assert_eq!(p.merge(b"u=1, =bad"), None);
        assert_eq!(p, ExtensiblePriority::new(5, false));

        // 2. auth::unescape_quoted & forwarded::unescape_quoted direct tests
        let mut ubuf = [0u8; 32];
        {
            let mut s = SliceSink::new(&mut ubuf);
            assert_eq!(auth_unescape(b"plain", &mut s), Ok(5));
            assert_eq!(s.as_slice(), b"plain");
        }
        {
            let mut s = SliceSink::new(&mut ubuf);
            assert_eq!(auth_unescape(b"a\\\"b\\\\c", &mut s), Ok(5));
            assert_eq!(s.as_slice(), b"a\"b\\c");
        }
        assert_eq!(auth_unescape(b"dangling\\", &mut SliceSink::new(&mut ubuf)), Err(marbhttp_header_secure::auth::AuthError::InvalidParam));
        assert_eq!(auth_unescape(b"toolong", &mut SliceSink::new(&mut ubuf[..3])), Err(marbhttp_header_secure::auth::AuthError::BufferTooSmall));
        {
            let mut s = SliceSink::new(&mut ubuf);
            assert_eq!(fwd_unescape(b"plain", &mut s), Ok(5));
            assert_eq!(s.as_slice(), b"plain");
        }
        {
            let mut s = SliceSink::new(&mut ubuf);
            assert_eq!(fwd_unescape(b"x\\\"y\\\\z", &mut s), Ok(5));
            assert_eq!(s.as_slice(), b"x\"y\\z");
        }
        assert_eq!(fwd_unescape(b"dangling\\", &mut SliceSink::new(&mut ubuf)), Err(marbhttp_header_secure::forwarded::ForwardedError::InvalidSyntax));
        assert_eq!(fwd_unescape(b"toolong", &mut SliceSink::new(&mut ubuf[..3])), Err(marbhttp_header_secure::forwarded::ForwardedError::Overflow));

        // 3. FieldBlock (arena.rs) direct push / get / clear / provenance flags (alloc)
        #[cfg(feature = "alloc")]
        {
            let mut fb = marbhttp_header_secure::binary_http::FieldBlock::new();
            assert!(fb.is_empty());
            fb.push(b"host", b"example.com");
            fb.push_with_flags(b"authorization", b"Bearer tok", true, false, true);
            assert_eq!(fb.len(), 2);
            assert_eq!(fb.get(0), Some((b"host".as_slice(), b"example.com".as_slice())));
            assert_eq!(fb.get(1), Some((b"authorization".as_slice(), b"Bearer tok".as_slice())));
            assert_eq!(fb.get(2), None);
            assert!(!fb.is_never_indexed(0));
            assert!(fb.is_never_indexed(1));
            fb.clear();
            assert!(fb.is_empty());
        }

        // 4. binary_http framing accessors
        assert_eq!(response_framing(204, Some(10), RequestMethod::Other), Framing::NoBody);
        assert_eq!(response_framing(200, Some(10), RequestMethod::Head), Framing::NoBody);
        assert_eq!(response_framing(200, Some(10), RequestMethod::Connect), Framing::NoBody);
        assert_eq!(response_framing(200, Some(10), RequestMethod::Other), Framing::ContentLength(10));
        assert_eq!(expected_response_body_len(200, Some(10), RequestMethod::Other), Some(10));
        assert_eq!(expected_response_body_len(304, Some(10), RequestMethod::Other), Some(0));
        assert_eq!(expected_response_body_len(200, Some(10), RequestMethod::Head), Some(0));

        // 5. Moved ContentRange & TypedHeader in marbhttp-header-secure (no_std)
        let cr = parse_content_range(b"bytes 0-99/200").unwrap();
        assert_eq!(cr, ContentRange::bytes(ResolvedByteRange { start: 0, end: 99 }, Some(200)));
        let mut out = [0u8; 64];
        assert_eq!(format_content_range(ResolvedByteRange { start: 0, end: 99 }, Some(200), &mut out), Some("bytes 0-99/200"));
        assert_eq!(format_unsatisfied_content_range(200, &mut out), Some("bytes */200"));
        let mut sink = SliceSink::new(&mut out);
        assert_eq!(<ContentRange as TypedHeader>::encode(&cr, &mut sink), Ok(14));
        assert_eq!(sink.as_slice(), b"bytes 0-99/200");
        assert_eq!(<ContentRange as TypedHeader>::decode(b"bytes 10-5/200"), Err(RangeError::InvalidBounds));
    }

    #[test]
    fn perf_hot_path_regression_guards() {
        use marbhttp_header_secure::content_disposition::{_parse_ext_value, DispositionError};
        use marbhttp_header_secure::{is_forbidden_trailer_name, sfv, validate_request_headers_strict, ContentRange, Header, ResolvedByteRange, SecureConfig, SinkOverflow, SliceSink, Span, StrictTransportSecurity};
        // 1. Digit-bearing header names on fast path + forbidden trailer PHF edge cases
        let raw = b"Host: api.example.com\r\nX-Amz-Cf-Id-2: abc123\r\nX-Http2-Stream-Id: 42\r\nSec-Ch-Ua-2: \"Chromium\";v=\"120\"\r\n\r\n";
        let hdrs = [
            Header { name: Span { off: 0, len: 4 }, value: Span { off: 6, len: 15 } },
            Header { name: Span { off: 23, len: 13 }, value: Span { off: 38, len: 6 } },
            Header { name: Span { off: 46, len: 17 }, value: Span { off: 65, len: 2 } },
            Header { name: Span { off: 69, len: 11 }, value: Span { off: 82, len: 18 } },
        ];
        let s = validate_request_headers_strict(raw, &hdrs, &SecureConfig::default(), None, 1, None).unwrap();
        assert!(s.host.is_some());
        assert!(is_forbidden_trailer_name(b"Te"));
        assert!(is_forbidden_trailer_name(b"CONTENT-LENGTH"));
        assert!(!is_forbidden_trailer_name(b"t"));
        assert!(!is_forbidden_trailer_name(b"te2"));
        assert!(!is_forbidden_trailer_name(b"x-trailer-digest"));

        // 2. ExtValue single-pass UTF-8 boundaries (no 64B buffer / no from_utf8)
        let long_pct = b"utf-8''a%20b%20c%20d%20e%20f%20g%20h%20i%20j%20k%20l%20m%20n%20o%20p%20q%20r%20s%20t%20u%20v%20w%20x%20y%20z%20%E2%82%AC%E6%97%A5%E6%9C%AC%E8%AA%9E.pdf";
        let ev = _parse_ext_value(long_pct).unwrap();
        let mut dec = [0u8; 128];
        let mut dsink = SliceSink::new(&mut dec);
        let n = ev.decode(&mut dsink).unwrap();
        assert!(core::str::from_utf8(&dec[..n]).unwrap().ends_with("€日本語.pdf"));
        // Truncated UTF-8 sequence before ASCII and at end
        let trunc_mid = _parse_ext_value(b"utf-8''%E2%82abc").unwrap();
        let mut d2 = SliceSink::new(&mut dec);
        assert_eq!(trunc_mid.decode(&mut d2), Err(DispositionError::InvalidUtf8));
        let trunc_end = _parse_ext_value(b"utf-8''abc%E2%82").unwrap();
        let mut d3 = SliceSink::new(&mut dec);
        assert_eq!(trunc_end.decode(&mut d3), Err(DispositionError::InvalidUtf8));
        // Non-UTF-8 charset allows raw high bytes
        let iso = _parse_ext_value(b"iso-8859-1''%E9.txt").unwrap();
        let mut d4 = SliceSink::new(&mut dec);
        let n4 = iso.decode(&mut d4).unwrap();
        assert_eq!(&dec[..n4], &[0xE9, b'.', b't', b'x', b't']);

        // 3. ContentRange & HSTS exact-fit vs 1-byte-short SliceSink
        let cr = ContentRange::bytes(ResolvedByteRange { start: 0, end: 1023 }, Some(2048));
        let mut exact = [0u8; 17];
        let mut s_exact = SliceSink::new(&mut exact);
        assert_eq!(cr.encode(&mut s_exact), Ok(17));
        assert_eq!(s_exact.as_slice(), b"bytes 0-1023/2048");
        let mut short = [0u8; 16];
        let mut s_short = SliceSink::new(&mut short);
        assert_eq!(cr.encode(&mut s_short), Err(SinkOverflow));
        let hsts = StrictTransportSecurity { max_age: 31_536_000, include_sub_domains: true, preload: true };
        let mut hbuf = [0u8; 44];
        let mut hs = SliceSink::new(&mut hbuf);
        assert_eq!(hsts.encode(&mut hs), Ok(44));
        assert_eq!(hs.as_slice(), b"max-age=31536000; includeSubDomains; preload");

        // 4. SFV dict member dedup (>8 and >32 entries)
        let keys: [&[u8]; 36] = [
            b"k00", b"k01", b"k02", b"k03", b"k04", b"k05", b"k06", b"k07", b"k08", b"k09", b"k10", b"k11", b"k12", b"k13", b"k14", b"k15", b"k16", b"k17", b"k18", b"k19", b"k20", b"k21", b"k22", b"k23", b"k24", b"k25",
            b"k26", b"k27", b"k28", b"k29", b"k30", b"k31", b"k32", b"k33", b"k00", b"k15",
        ];
        let entries: [(&[u8], sfv::MemberEntry<'_>); 36] = core::array::from_fn(|i| (keys[i], sfv::MemberEntry::Item(sfv::BareItem::Integer(i as i64), &[])));
        let mut sbuf = [0u8; 512];
        let mut ssink = SliceSink::new(&mut sbuf);
        let sn = sfv::encode_dict_members(&entries, &mut ssink).unwrap();
        let sout = core::str::from_utf8(&sbuf[..sn]).unwrap();
        assert!(sout.contains("k00=34"));
        assert!(sout.contains("k15=35"));
        assert!(!sout.contains("k00=0"));

        // 5. binary_http short 1..=3B header names + 0/1/2/40 cookies
        #[cfg(feature = "alloc")]
        {
            use marbhttp_header_secure::binary_http::{write_http1_request, OutboundHeaderValidator, OutboundMode};
            use marbhttp_header_secure::RequestHead;
            let cfg = SecureConfig::default();
            let mut v = OutboundHeaderValidator::new(OutboundMode::Request);
            v.push_regular(b"x", b"1", false, false, &cfg).unwrap();
            v.push_regular(b"te", b"trailers", false, false, &cfg).unwrap();
            v.push_regular(b"age", b"10", false, false, &cfg).unwrap();
            v.push_regular(b"via", b"1.1 proxy", false, false, &cfg).unwrap();

            let run_req = |pairs: &[(&[u8], &[u8])]| -> String {
                let mut buf = Vec::new();
                let push = |b: &mut Vec<u8>, s: &[u8]| -> Span {
                    let off = b.len() as u32;
                    b.extend_from_slice(s);
                    Span { off, len: s.len() as u32 }
                };
                let m = push(&mut buf, b"GET");
                let a = push(&mut buf, b"example.com");
                let p = push(&mut buf, b"/");
                let hdrs: Vec<Header> = pairs.iter().map(|&(k, val)| Header { name: push(&mut buf, k), value: push(&mut buf, val) }).collect();
                let mut out = Vec::new();
                write_http1_request(m, Some(a), Some(p), None, &hdrs, &buf, &mut out).unwrap();
                String::from_utf8(out).unwrap()
            };
            assert!(run_req(&[(b"accept", b"*/*")]).starts_with("GET / HTTP/1.1\r\n"));
            assert!(run_req(&[(b"cookie", b"a=1")]).contains("cookie: a=1\r\n"));
            assert!(run_req(&[(b"cookie", b"a=1"), (b"cookie", b"b=2")]).contains("cookie: a=1; b=2\r\n"));
            let many_cookies: Vec<(&[u8], &[u8])> = (0..40).map(|_| (b"cookie".as_slice(), b"k=v".as_slice())).collect();
            assert_eq!(run_req(&many_cookies).matches("k=v").count(), 40);

            // 6. RequestHead inline (<=16B method, <=64B target) vs heap transitions
            let mut cfg_custom = cfg;
            cfg_custom.allow_any_method = true;
            let mut head = RequestHead::new(b"GET", b"/api/v1/users").unwrap();
            assert_eq!((head.method(), head.target()), (b"GET".as_slice(), b"/api/v1/users".as_slice()));
            let long_method = b"CUSTOM-LONG-HTTP-METHOD-NAME";
            let long_target = b"/api/v1/organizations/1234567890/projects/abcdefghijklmnopqrstuvwxyz/items?page=1";
            head.set_method(long_method, &cfg_custom).unwrap();
            head.set_target(long_target, &cfg_custom).unwrap();
            assert_eq!((head.method(), head.target()), (long_method.as_slice(), long_target.as_slice()));
            head.set_method(b"POST", &cfg_custom).unwrap();
            head.set_target(b"/short", &cfg_custom).unwrap();
            assert_eq!((head.method(), head.target()), (b"POST".as_slice(), b"/short".as_slice()));
        }
    }
}
