use marbhttp_header_secure::SecureError::*;
use marbhttp_header_secure::*;

type Res = Result<SecureMetadata, SecureError>;
macro_rules! th {
    (items $($i:item)*) => { $($i)* };
    (err $f:expr; $($s:expr => $e:expr),* $(,)?) => { $(for x in pipes($s) { assert_eq!($f(x), Err($e)); })* };
    (ok $f:expr; $($s:expr),* $(,)?) => { $(for x in pipes($s) { assert!($f(x).is_ok()); })* };
    (disp $($v:ident),*) => { $(let s = format!("{}", $v); assert!(!s.is_empty() && s != format!("{:?}", $v) && core::error::Error::source(&$v).is_none());)* };
    (eq $($a:expr => $b:expr;)*) => { $(assert_eq!($a, $b);)* };
    (all $($e:expr;)*) => { $(assert!($e);)* };
    (qsig $c:expr; $($raw:expr, $v:expr, $ka:expr, $upg:expr;)*) => { $(let (m, mp, mf) = (req($raw, &$c, $v, false).unwrap(), req($raw, &$c, $v, true).unwrap(), feed($raw, &$c, $v, None).unwrap()); let ro = SecureOutcome::_from_meta($raw.len(), sp(0, 3), sp(4, 1), $v, 0, m); assert_eq!((m, mp, m.should_keep_alive_request($v), m.is_protocol_upgrade(), ro.should_keep_alive(), ro.is_protocol_upgrade()), (mf, mf, $ka, $upg, $ka, $upg)); assert_ne!(SecureStatus::Complete(ro), SecureStatus::Partial);)* };
    (rsig $c:expr; $($raw:expr, $v:expr, $cd:expr, $ka:expr, $nb:expr, $upg:expr;)*) => { $(let (m, mp, mf) = (resp($raw, &$c, $v, Some($cd), false).unwrap(), resp($raw, &$c, $v, Some($cd), true).unwrap(), feed($raw, &$c, $v, Some(Some($cd))).unwrap()); let ro = SecureResponseOutcome::_from_meta($raw.len(), $v, $cd, sp(13, 2), 0, m); assert_eq!((m, mp, m.should_keep_alive_response($v, Some($cd)), ro.should_keep_alive_for_method(RequestMethod::Other), ro.should_keep_alive_without_body(), ro.is_protocol_upgrade()), (mf, mf, $ka, $ka, $nb, $upg)); assert_ne!(SecureResponseStatus::Complete(ro), SecureResponseStatus::Partial);)* };
    (cfg $c:expr => $($m:ident($v:expr)),*) => {{ let mut x = $c; $(x = x.$m($v);)* x }};
}

th!(items
    const fn sp(off: u32, len: u32) -> Span { Span { off, len } }
    const fn hdr(a: u32, b: u32, c: u32, d: u32) -> Header { Header { name: sp(a, b), value: sp(c, d) } }
    fn toks(s: &[u8]) -> impl Iterator<Item = &[u8]> { s.split(|&b| b == b' ').filter(|x| !x.is_empty()) }
    fn pipes(s: &[u8]) -> impl Iterator<Item = &[u8]> { s.split(|&b| b == b'|') }
    fn qhdr(h: &[u8]) -> Vec<u8> { [b"GET /x HTTP/1.1\r\nHost: a.com\r\n".as_slice(), h, b"\r\n"].concat() }
    fn rline(b: &[u8]) -> (Span, Span) { let s1 = b.iter().position(|&x| x == b' ').unwrap(); let s2 = b[s1 + 1..].iter().position(|&x| x == b' ').unwrap() + s1 + 1; (sp(0, s1 as u32), sp((s1 + 1) as u32, (s2 - s1 - 1) as u32)) }
    fn split(buf: &[u8], trim: bool) -> Vec<Header> {
        let (mut out, mut pos) = (Vec::new(), 0);
        while pos < buf.len() {
            let lf = buf[pos..].iter().position(|&b| b == b'\n').map_or(buf.len(), |i| pos + i);
            let line = &buf[pos..if lf > pos && buf[lf - 1] == b'\r' { lf - 1 } else { lf }];
            if line.is_empty() { break; }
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
    fn req(b: &[u8], c: &SecureConfig, v: u8, pre: bool) -> Res { let ((m, p), hs) = (rline(b), split(b, pre)); if pre { validate_preparsed_request_headers(b, &hs, c, Some(p), v, Some(m)) } else { validate_request_headers_strict(b, &hs, c, Some(p), v, Some(m)) } }
    fn resp(b: &[u8], c: &SecureConfig, v: u8, s: Option<u16>, pre: bool) -> Res { let hs = split(b, pre); if pre { validate_preparsed_response_headers(b, &hs, c, v, s) } else { validate_response_headers(b, &hs, c, v, s) } }
    fn feed(b: &[u8], c: &SecureConfig, v: u8, st: Option<Option<u16>>) -> Res {
        let mut f = if st.is_some() { FramingState::new_response(c) } else { FramingState::new(c) };
        for h in split(b, true) { f.header(b, h.name, h.value, v, true); }
        match st { Some(s) => f.finish(b, None, None, v, s), None => { let (m, p) = rline(b); f.finish(b, Some(m), Some(p), v, None) } }
    }
    fn parity(r: &[u8], ver: u8, cf: &SecureConfig) {
        let (hs, mut f, mut o, mut b, m0, p0) = (split(r, true), FramingState::new(cf), FramingState::new(cf), FramingState::new(cf), Some(sp(0, 3)), Some(sp(4, 1)));
        o.record_crlf(true); b.record_crlf(true);
        for &h in &hs { f.header(r, h.name, h.value, ver, true); o.header_no_underscores(r, h.name, h.value, ver); }
        b.headers_no_underscores(r, &hs, ver);
        let exp = f.finish(r, m0, p0, ver, None);
        assert_eq!((o.error(), b.error(), o.finish(r, m0, p0, ver, None), b.finish(r, m0, p0, ver, None)), (f.error(), f.error(), exp, exp));
    }

    #[test] fn host_target_and_method_matrix() {
        let (c, br, am) = (SecureConfig::default(), SecureConfig::default().with_allow_browser_target(true), SecureConfig::default().with_allow_any_method(true));
        let r1 = |x: &[u8]| req(x, &c, 1, false);
        let ok_h = b"a a.b api.io localhost example.com dead.beef sub-1.Example.COM api-v2.internal.service.example.com 123.example.com example.123.com 3com.example example.3com a1.example a.b-c.d1 a. example.com. example.com.:80 example.com.: a.com: example.com:80 example.com:0 example.com:65535 example.com:8080 a:80 www.kittyhell.com www.kittyhell.com:8080 a2345678901234567 a2345678.b12345678 sub.domain.example.com sub12.domain.example.com:443 0.0.0.0 0.0.0.0:0 1.2.3.4 1.2.3.4. 1.2.3.4.: 1.2.3.4:8080 10.0.0.1:00080 127.0.0.1 127.0.0.1. 127.0.0.1: 127.0.0.1:80 127.0.0.1.:8090 127.0.0.1:65535 255.255.255.255:65535 [::] [::1] [::1]: [::1]:443 [::1]:65535 [2001:db8::1] [2001:db8:85a3:0:0:8a2e:370:7334]:8080 [1:2:3:4:5:6:7:8] [1:2:3:4:5:6::7] [fe80::1]:8080 [::ffff:01.2.3.4] [::ffff:192.0.2.1]:443 foo_bar.example.com foo~bar.example.com foo%20bar.example.com foo%2Fbar.com:8080";
        let bad_h = b". .. .example.com example..com example.com.. .:80 ..:80 example..com:80 : :80 example.com:65536 example.com:99999 example.com:000080 example.com:abc example.com:80a a:b:80 example.com::80 0 01 0177.0.0.1 0177.0.0.1. 0177.0.0.1:80 127.0.0.01 127.00.0.1:80 018.0.0.1 0x7f.0.0.1 0x7f000001 0x7f.1 2130706433 127.1 127.0.1 1.2.3:80 127.0.0.256 1.2.3.256:80 256.1.1.1 1a.2.3.4 1.2.3.4.5:80 example.123 example.123. example.123:80 foo.999 123.example.456 a.0x7f example.0x10 a2345678.012345678 a23456789012345..a a234567890123456..cdefgh a23456789012345/example 127.0.0.1:65536 127.0.0.1:000080 127.0.0.1:80:90 127.0.0.1..:80 999999999999999999999 1.2.3.99999999999999:80 [::ffff:1.2.3.99999999999999] [ ] [] [::1 ::1] [::1]x [::1]:65536 [::1]:abc [::1%eth0] [::1%25eth0] [:::1] [::1:] [:1::] [1::2::3] [2001:db8::gggg] [2001:db8::12345] [1:2:3:4:5:6:7] [1:2:3:4:5:6:7::8] [1:2:3:4:5:6:7:8::] [::1:2:3:4:5:6:7:8] [1:2:3:4:5:6:7:8:9] [::ffff:192.0.2.256] [::ffff:192.0.2.1:80] example.com/path example.com?q=1 example.com#frag user@example.com example.com\\foo foo[bar].com foo]bar.com foo%2.com foo%zz.com foo%.com";
        for h in toks(ok_h) { assert!(host_valid(h) && r1(&[b"GET /x HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\n\r\n"].concat()).is_ok()); }
        for h in toks(bad_h).chain(pipes(b"|exam ple.com|example\x00.com|example\x7f.com|ex\x80ample.com")) {
            assert!(!host_valid(h));
            if value_control_free(h) { assert_eq!(r1(&[b"GET /x HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\n\r\n"].concat()), Err(MalformedHost)); }
        }
        let mk = |n, l| (0..n).map(|_| vec![b'a'; l]).collect::<Vec<_>>().join(&b'.');
        let (h255, h255p) = (mk(4, 63), [mk(3, 63).as_slice(), b".", &[b'b'; 58], b":8080"].concat());
        th!(all host_valid(&[b'a'; 63]); !host_valid(&[b'a'; 64]); host_valid(&h255); !host_valid(&[h255.as_slice(), b"."].concat()); host_valid(&h255p); !host_valid(&[b"z".as_slice(), &h255p].concat()););
        for (s, es, eb) in [(b"/caf%C3%A9 /a%20b /%D8%A7 /a:b@c~d /a/b?x=1&y=2 /a?b?c".as_slice(), true, true), (b"/search?q=a[0] /a|b /x{y} /a^b /a`b /a\"b /a<b> /a<b /a{b /a\\b http://a.com/s?q=[1] http://a.com/a\\b", false, true), (b"/a#b /a\tb //evil.com/x /caf\xc3 /caf\xc3\xa9 /a%zz /a% /a%2 /a%2G http://a.com/a%zz", false, false)] {
            for t in toks(s) { let b = [b"GET ".as_slice(), t, b" HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat(); assert_eq!((r1(&b).is_ok(), req(&b, &br, 1, false).is_ok()), (es, eb)); }
        }
        for m in toks(b"PROPFIND QUERY FOO") { assert!(req(&[m, b" /x HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat(), &am, 1, false).is_ok()); }
        th!(ok r1; b"OPTIONS * HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://a.com:/x HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET https://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET HTTP://EXAMPLE.COM:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n|DELETE /x HTTP/1.1\r\nHost: a.com\r\n\r\n");
        th!(err r1;
            b"GET http://evil.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET http://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET https://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT internal.corp:443 HTTP/1.1\r\nHost: public.com:443\r\n\r\n" => HostAuthorityMismatch,
            b"GET http://0177.0.0.1/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT 0177.0.0.1:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|CONNECT a.com: HTTP/1.1\r\nHost: a.com:\r\n\r\n|CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT /path HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT http://example.com:443/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n|GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|GET * HTTP/1.1\r\nHost: a.com\r\n\r\n|POST * HTTP/1.1\r\nHost: a.com\r\n\r\n" => MalformedRequestTarget,
            b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n|CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n" => UnexpectedBody,
            b"GET /x HTTP/1.1\r\n\r\n" => MissingHost,
            b"GET /x HTTP/1.1\r\nHost: \r\n\r\n|GET /x HTTP/1.1\r\nHost:\r\n\r\n" => MalformedHost,
            b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n|get /x HTTP/1.1\r\nHost: a.com\r\n\r\n|PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n" => UnknownMethod
        );
        let bm = b"GE\x01T /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        th!(eq req(b"GET /x HTTP/1.0\r\n\r\n", &c, 0, false).is_ok() => true; req(bm, &am, 1, false) => Err(MalformedMethod); r1(bm) => Err(UnknownMethod); validate_method(b"GET BAD;M", sp(0, 3), &c) => Ok(()); validate_method(b"GET BAD;M", sp(4, 5), &am) => Err(MalformedMethod); validate_method(b"GET BAD;M", sp(0, 0), &am) => Err(MalformedMethod); validate_method(b"GET", sp(99, 3), &c) => Err(Parse(ParseError::Invalid)););
    }

    #[test] fn name_value_and_injection_matrix() {
        let (c, lus, rel, p0, m0) = (SecureConfig::default(), SecureConfig::default().with_strict_no_underscores(false), SecureConfig::default().with_strict_crlf(false), Some(sp(4, 1)), Some(sp(0, 3)));
        th!(eq req(&qhdr(b"X_Custom_Id: 123\r\n"), &lus, 1, false).is_ok() => true; req(&qhdr(b"X_Custom_Id: 123\r\n"), &c, 1, false) => Err(UnderscoreInHeaderName););
        th!(all toks(b"content-length Content-Length CONTENT-LENGTH").all(_swar::is_content_length_14); pipes(b"content\rlength|content_length|content-lengt|content-lengthx").all(|x| !_swar::is_content_length_14(x)); toks(b"transfer-encoding Transfer-Encoding TRANSFER-ENCODING").all(_swar::is_transfer_encoding_17); pipes(b"transfer\rencoding|transfer_encoding|transfer-encodin|transfer-encodingx").all(|x| !_swar::is_transfer_encoding_17(x)); normalized_eq_security(b"Content_Length", b"content-length"); !normalized_eq_security(b"H_ost", b"host"); stripped_eq_security(b"_Host_", b"host"); !stripped_eq_security(b"Content_Length", b"content-length"););
        for n in toks(b"Con_nection _Connection HTTP2_Settings Up_grade Content_Length Transfer_Encoding H_ost") { let b = qhdr(&[n, b": val\r\n"].concat()); assert_eq!((req(&b, &lus, 1, false), feed(&b, &lus, 1, None)), (Err(UnderscoreInHeaderName), Err(UnderscoreInHeaderName))); }
        for len in [0, 1, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65] {
            for tr in [b"\x00\x7f\x01\r\n\r\n                ".as_slice(), b""] {
                let (rb, qb) = ([b"X-Val: ".as_slice(), &vec![b'a'; len], tr].concat(), [b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Val: ".as_slice(), &vec![b'a'; len], tr].concat());
                let (rhs, qhs) = ([hdr(0, 5, 7, len as u32)], [hdr(16, 4, 22, 5), hdr(29, 5, 36, len as u32)]);
                assert!(validate_response_headers(&rb, &rhs, &rel, 1, Some(200)).is_ok() && validate_request_headers_strict(&qb, &qhs, &rel, p0, 1, m0).is_ok());
                if len > 0 { for b in [0u8, 9, 10, 13, 31, 32, 126, 127, 128, 255] { let (exp, mut r2, mut q2) = ((b == 9 || b > 31) && b != 127, rb.clone(), qb.clone()); (r2[7 + len - 1], q2[36 + len - 1]) = (b, b); assert_eq!((validate_response_headers(&r2, &rhs, &rel, 1, Some(200)).is_ok(), validate_request_headers_strict(&q2, &qhs, &rel, p0, 1, m0).is_ok()), (exp, exp)); } }
            }
        }
        for inj in pipes(b"a\r\nX-Inj: 1|a\nX-Inj: 1|a\rX-Inj: 1|a\x00b") {
            let (qb, rb) = ([b"GET / HTTP/1.1\r\nHost: a.com\r\nX-V: ".as_slice(), inj, b"\r\n\r\n"].concat(), [b"HTTP/1.1 200 OK\r\nX-V: ".as_slice(), inj, b"\r\n\r\n"].concat());
            let (qhs, rhs) = ([hdr(16, 4, 22, 5), hdr(29, 3, 34, inj.len() as u32)], [hdr(17, 3, 22, inj.len() as u32)]);
            th!(eq validate_request_headers_strict(&qb, &qhs, &c, p0, 1, m0) => Err(MalformedHeaderValue); validate_response_headers(&rb, &rhs, &c, 1, Some(200)) => Err(MalformedHeaderValue); validate_response_headers(&rb, &rhs, &c.with_allow_relaxed_header_values(true), 1, Some(200)) => Err(MalformedHeaderValue););
        }
    }

    #[test] fn framing_crlf_limits_signals_and_config() {
        let c = SecureConfig::default();
        let (ate, lcrlf, rr, lim, clim, am) = (c.with_allow_te_list(true), c.with_strict_crlf(false), c.with_allow_relaxed_header_values(true), c.with_max_headers(2), c.with_max_name(8).with_max_value(10).with_max_target(6), c.with_allow_any_method(true));
        let (r1, rcl, base, inv, p2, m2) = (|x: &[u8]| req(x, &c, 1, false), |x: &[u8]| req(x, &clim, 1, false), b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", Err(Parse(ParseError::Invalid)), sp(4, 2), sp(0, 3));
        let (qchk, rc) = (|h: &[u8]| { let r = qhdr(h); let a = r1(&r); assert_eq!(a, feed(&r, &c, 1, None)); a }, |b, hs: &[Header], p, m| validate_request_headers_strict(b, hs, &c, Some(p), 1, Some(m)));
        for n in [1, 4, 7, 10, 14, 16, 17, 24, 32, 48] { parity(&[b"GET / HTTP/1.1\r\nHost: ex.com\r\n".as_slice(), &vec![b'a'; n], b": v\r\n\r\n"].concat(), 1, &c); }
        for r in pipes(b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ChUnKeD\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nConnection: host\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nContent-Length: 00000000000000000005\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n|GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n|GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n") { parity(r, 1, &c); }
        for (r, v, cfg) in [(b"GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n".as_slice(), 1, &ate), (b"GET / HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n", 0, &c), (b"GET / HTTP/1.1\r\nHost: bad..host\r\nUpgrade: websocket\r\nX-Too-Long-Name: v\r\n\r\n", 1, &c.with_max_name(12))] { parity(r, v, cfg); }
        for t in pipes(b"Host: ok.com\r\n|Content-Length: 128\r\n|Content-Length: 1\r\nContent-Length: 2\r\n|Content-Length: 9999999999999999999\r\n|Content-Length: \r\n|Content-Length: abc\r\n|Transfer-Encoding: chunked\r\n|Transfer-Encoding: gzip\r\n|Content-Length: 5\r\nTransfer-Encoding: chunked\r\n|Upgrade: websocket\r\n|Connection: host\r\n|Bad;Name: ok\r\n|X-Ctrl: \x01\r\n|X-Bare: ok\n") { assert_eq!(r1(&[b"GET /x HTTP/1.1\r\nHost: bad..host\r\n".as_slice(), t, b"\r\n"].concat()), Err(MalformedHost)); }
        for (s, so, lo) in [(b"chunked|CHUNKED".as_slice(), true, true), (b"gzip, chunked|deflate, gzip, chunked|  gzip , \t chunked  |br,chunked", false, true), (b"|gzip|chunked, gzip|chunked, chunked|gzip, chunked, chunked|, chunked|gzip, , chunked|gzip, chunked,|gz;ip, chunked|gz ip, chunked", false, false)] { for v in pipes(s) { let (qb, rb) = ([b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ".as_slice(), v, b"\r\n\r\n"].concat(), [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ".as_slice(), v, b"\r\n\r\n"].concat()); assert_eq!((te_chunked(v, false), te_chunked(v, true), req(&qb, &ate, 1, false).is_ok(), resp(&rb, &ate, 1, Some(200), false).is_ok()), (so, lo, lo, lo)); } }
        for (b, v) in [(b"GET /x HTTP/1.1\nHost: a.com\r\n\r\n".as_slice(), 1u8), (b"GET /x HTTP/1.0\n\r\n", 0), (b"GET /x HTTP/1.1\r\nHost: a.com\nX: y\r\n\r\n", 1), (b"GET /x HTTP/1.1\r\nHost: a.com  \n\r\n", 1), (b"GET /x HTTP/1.1\r\nHost: a.com\r\n\n", 1), (b"GET /x HTTP/1.0\r\n\n", 0)] { assert_eq!((req(b, &c, v, false), req(b, &c, v, true)), (Err(BareLineEnding), Err(BareLineEnding))); assert!(req(b, &lcrlf, v, false).is_ok() && req(b, &lcrlf, v, true).is_ok()); }
        for b in pipes(b"HTTP/1.1 200 OK\nContent-Length: 5\r\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5  \n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\n|HTTP/1.1 204 No Content\n\r\n|HTTP/1.1 204 No Content\n\n|HTTP/1.1 204 No Content\r\n\n") { assert_eq!((resp(b, &c, 1, Some(200), false), resp(b, &c, 1, Some(200), true)), (Err(BareLineEnding), Err(BareLineEnding))); assert!(resp(b, &lcrlf, 1, Some(200), false).is_ok() && resp(b, &lcrlf, 1, Some(200), true).is_ok()); }
        for (s, cl_ok, te_ok) in [(None, true, true), (Some(100), false, false), (Some(101), false, false), (Some(200), true, true), (Some(204), false, false), (Some(304), true, false)] { assert_eq!((resp(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", &c, 1, s, false).is_ok(), resp(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", &c, 1, s, false).is_ok()), (cl_ok, te_ok)); }
        let (pe, msg, w) = (ParseError::Invalid, format!("{}", ParseError::Invalid), Parse(ParseError::Invalid)); assert!(!msg.is_empty() && msg != format!("{pe:?}") && core::error::Error::source(&pe).is_none()); assert_eq!((format!("{w}"), format!("{}", core::error::Error::source(&w).unwrap())), (msg.clone(), msg));
        for (raw, exp) in [(b"CoNnEcT /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), Some(MalformedRequestTarget)), (b"CoNnEcT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", Some(UnexpectedBody)), (b"CONNEC /x HTTP/1.1\r\nHost: a.com\r\n\r\n", None), (b"CONNECTX /x HTTP/1.1\r\nHost: a.com\r\n\r\n", None)] {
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

    #[test] fn hardening_robustness_and_simd_parity() {
        let (c, br) = (SecureConfig::default(), SecureConfig::default().with_allow_browser_target(true));
        let (r1, p1) = (|x: &[u8]| req(x, &c, 1, false), |x: &[u8]| req(x, &c, 1, true));
        // 1. value_control_free + short final headers with HTAB (0x09) and obs-text (0x80..=0xFF)
        for len in [0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65] {
            for &ch in &[0x09u8, 0x20, 0x7e, 0x80, 0xc3, 0xff] {
                let mut v = vec![b'a'; len];
                if len > 0 { v[0] = ch; v[len / 2] = ch; v[len - 1] = ch; }
                assert!(value_control_free(&v));
                let raw = [b"GET / HTTP/1.1\r\nHost: a.com\r\nX-V: ".as_slice(), &v, b"\r\n\r\n"].concat();
                let hs = [hdr(16, 4, 22, 5), hdr(29, 3, 34, len as u32)];
                assert!(validate_request_headers_strict(&raw, &hs, &c, Some(sp(4, 1)), 1, Some(sp(0, 3))).is_ok());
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
        // 2. Percent-encoded URLs (%XX) and @, ~, $ across 16/32/64B boundaries
        for off in [0usize, 1, 14, 15, 16, 30, 31, 32, 47, 48, 63, 64] {
            let pre = vec![b'a'; off];
            for tok in [b"%20".as_slice(), b"%C3%A9", b"@user", b"~home", b"$var", b"!bang"] {
                let target = [b"/".as_slice(), &pre, tok, b"/tail0123456789abcdef"].concat();
                let raw = [b"GET ".as_slice(), &target, b" HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat();
                assert!(r1(&raw).is_ok() && p1(&raw).is_ok() && req(&raw, &br, 1, false).is_ok());
            }
            for bad in [b"%2".as_slice(), b"%zz", b"%2G", b"#frag", b"<tag>"] {
                let target = [b"/".as_slice(), &pre, bad, b"/tail0123456789abcdef"].concat();
                let raw = [b"GET ".as_slice(), &target, b" HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat();
                assert_eq!(r1(&raw), Err(MalformedRequestTarget));
            }
        }
        // 3. Long 64-255B cloud/K8s FQDNs and host:port edge cases
        let k8s_ok = [
            b"my-service.my-namespace.svc.cluster.local.us-east-1.compute.internal".as_slice(),
            b"my-service.my-namespace.svc.cluster.local.us-east-1.compute.internal:8443",
            b"my-service.my-namespace.svc.cluster.local.us-east-1.compute.internal.:443",
            b"api-v2.prod-cluster-01.eu-west-1.internal.service.example-corp.cloud:65535",
            b"a1.b2:80",
            b"127.0.0.1.:8090",
        ];
        for h in k8s_ok { assert!(host_valid(h), "expected valid host: {}", String::from_utf8_lossy(h)); }
        let l63 = vec![b'a'; 63];
        let l64 = vec![b'a'; 64];
        for h in [
            [l63.as_slice(), b".", &l63, b":443"].concat(),
            [l63.as_slice(), b".", &l63, b".", &l63].concat(),
        ] { assert!(host_valid(&h)); }
        for h in [
            [l64.as_slice(), b".com"].concat(),
            [b"sub.".as_slice(), &l64, b".com"].concat(),
            [b"sub.".as_slice(), &l64, b":443"].concat(),
            [l63.as_slice(), b".", &l64].concat(),
            [l63.as_slice(), b"..com"].concat(),
            [l63.as_slice(), b".123:443"].concat(),
            [l63.as_slice(), b".com:65536"].concat(),
            [l63.as_slice(), b".com:000080"].concat(),
        ] { assert!(!host_valid(&h)); }
        // 4. Preparsed strict CRLF edge cases & error precedence
        for raw in [
            b"GET /x HTTP/1.1\r\nHost: a.com  \r\nX-Pad: val\t \r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-A: 1\r\nX-B: 2\r\n\r\n",
        ] { assert!(p1(raw).is_ok() && r1(raw).is_ok()); }
        assert_eq!(p1(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Bare: ok\nContent-Length: abc\r\n\r\n"), Err(BareLineEnding));
        assert_eq!(p1(b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Bare: ok\nContent-Length: abc\r\n\r\n"), Err(MalformedHost));
        assert_eq!(resp(b"HTTP/1.1 200 OK\r\nX-A: 1  \r\nContent-Length: 5 \t\r\n\r\n", &c, 1, Some(200), true).unwrap().content_length, Some(5));
        assert_eq!(resp(b"HTTP/1.1 200 OK\r\nX-A: 1\nContent-Length: abc\r\n\r\n", &c, 1, Some(200), true), Err(BareLineEnding));
        // 5. Robustness: malformed caller spans, overflows, ver >= 2, method=None + bad path
        let base = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let _ = sp(u32::MAX, u32::MAX).as_range();
        assert_eq!(validate_request_headers_strict(base, &[hdr(17, 4, 23, 5)], &c, Some(sp(4, 2)), 2, Some(sp(0, 3))), Err(Parse(ParseError::Invalid)));
        assert_eq!(validate_response_headers(b"HTTP/1.1 200 OK\r\n\r\n", &[], &c, 2, Some(200)), Err(Parse(ParseError::Invalid)));
        assert_eq!(validate_request_headers_strict(b"GET //evil HTTP/1.1\r\nHost: a.com\r\n\r\n", &[hdr(21, 4, 27, 5)], &c, Some(sp(4, 6)), 1, None), Err(MalformedRequestTarget));
        assert_eq!(validate_request_headers_strict(base, &[], &c, Some(sp(u32::MAX, 1)), 0, None), Err(Parse(ParseError::Invalid)));
        let mut fr = FramingState::new(&c);
        fr.header(base, sp(0, 0), sp(0, 1), 1, true);
        assert_eq!(fr.error(), Some(MalformedHeaderName));
        let mut fr2 = FramingState::new(&c);
        fr2.header_no_underscores(base, sp(0, 0), sp(0, 1), 1);
        assert_eq!(fr2.error(), Some(MalformedHeaderName));
        let mut fr3 = FramingState::new(&c);
        fr3.header(base, sp(u32::MAX, 4), sp(0, 1), 1, true);
        assert_eq!(fr3.error(), Some(Parse(ParseError::Invalid)));
        let mut fr4 = FramingState::new(&c);
        fr4.headers_no_underscores(base, &[hdr(u32::MAX, 4, 0, 1)], 1);
        assert_eq!(fr4.error(), Some(Parse(ParseError::Invalid)));
        assert_eq!(FramingState::new(&c).finish(base, None, None, 2, None), Err(Parse(ParseError::Invalid)));
        // 6. FramingState parity with SEC_LEN_MASK-colliding non-security header names
        let mix = b"GET / HTTP/1.1\r\nDate: Tue, 23 Dec 2026 00:00:00 GMT\r\nETag: \"abc\"\r\nReferer: https://ex.com/\r\nUser-Agent: marb/1.0\r\nSet-Cookie: a=1\r\nSec-Fetch-Dest: document\r\nIf-Modified-Since: Tue, 23 Dec 2026 00:00:00 GMT\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 12\r\n\r\n";
        parity(mix, 1, &c);
        assert_eq!(r1(mix).unwrap().content_length, Some(12));
    }

    #[test] fn multiline_transfer_encoding_matrix() {
        let (def, ate) = (SecureConfig::default(), SecureConfig::default().with_allow_te_list(true));
        for hdrs in [
            b"Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n".as_slice(),
            b"Transfer-Encoding: deflate\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: CHUNKED\r\n",
            b"Transfer-Encoding: gzip, deflate\r\nTransfer-Encoding: br, chunked\r\n",
            b"Transfer-Encoding:   gzip \t\r\nTransfer-Encoding: \tchunked  \r\n",
        ] {
            let (qb, rb) = (qhdr(hdrs), [b"HTTP/1.1 200 OK\r\n".as_slice(), hdrs, b"\r\n"].concat());
            assert_eq!(req(&qb, &def, 1, false), Err(MalformedTransferEncoding));
            assert_eq!(resp(&rb, &def, 1, Some(200), false), Err(MalformedTransferEncoding));
            assert!(req(&qb, &ate, 1, false).unwrap().is_chunked && req(&qb, &ate, 1, true).unwrap().is_chunked);
            assert!(resp(&rb, &ate, 1, Some(200), false).unwrap().is_chunked && resp(&rb, &ate, 1, Some(200), true).unwrap().is_chunked);
            parity(&qb, 1, &ate);
        }
        assert_eq!(req(&qhdr(b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"), &def, 1, false), Err(DuplicateTransferEncoding));
        assert_eq!(req(&qhdr(b"Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n"), &def, 1, false), Err(DuplicateTransferEncoding));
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
            assert_eq!((req(&qb, &ate, 1, false), req(&qb, &ate, 1, true), feed(&qb, &ate, 1, None)), (Err(exp), Err(exp), Err(exp)));
            assert_eq!((resp(&rb, &ate, 1, Some(200), false), resp(&rb, &ate, 1, Some(200), true)), (Err(exp), Err(exp)));
            parity(&qb, 1, &ate);
        }
        assert_eq!(req(b"POST /x HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", &ate, 0, false), Err(MalformedTransferEncoding));
        assert_eq!(req(b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", &ate, 1, false), Err(UnexpectedBody));
        assert_eq!(resp(b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", &ate, 1, Some(204), false), Err(UnexpectedBody));
        assert_eq!(resp(b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n", &ate, 1, Some(304), false), Err(UnexpectedBody));
    }

    #[test] fn binary_http_extended_connect_matrix() {
        use binary_http::{validate_request, BinaryHttpError as BHE};
        let mk = |pairs: &[(&[u8], &[u8])]| {
            let (mut buf, mut hs) = (Vec::new(), Vec::with_capacity(pairs.len()));
            for &(n, v) in pairs {
                let no = buf.len() as u32; buf.extend_from_slice(n);
                let vo = buf.len() as u32; buf.extend_from_slice(v);
                hs.push(hdr(no, n.len() as u32, vo, v.len() as u32));
            }
            (buf, hs)
        };
        let (def, ext) = (SecureConfig::default(), SecureConfig::default().with_allow_extended_connect(true));
        for (pairs, want_proto) in [
            (&[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/chat"), (b":authority", b"server.example.com")][..], b"websocket".as_slice()),
            (&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":path", b"/wt?room=1"), (b":authority", b"wt.example.com:443"), (b"host", b"wt.example.com:443")], b"webtransport"),
            (&[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":path", b"/.well-known/masque/udp/192.0.2.6/443/"), (b":authority", b"proxy.example.org")], b"connect-udp"),
        ] {
            let (buf, hs) = mk(pairs);
            assert_eq!(validate_request::<false, true>(&hs, &buf, (0, 0), &def), Err(BHE::InvalidPseudoHeader));
            let head = validate_request::<false, true>(&hs, &buf, (0, 0), &ext).unwrap();
            assert_eq!(head.protocol.map(|s| s.as_slice(&buf)), Some(want_proto));
            assert!(head.scheme.is_some() && head.path.is_some() && head.authority.is_some());
        }
        let (cbuf, chs) = mk(&[(b":method", b"CONNECT"), (b":authority", b"a.example:443")]);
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
            let (buf, hs) = mk(pairs);
            assert_eq!(validate_request::<false, true>(&hs, &buf, (0, 0), &ext), Err(exp));
        }
        let (tbuf, ths) = mk(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.com")]);
        assert_eq!(validate_request::<false, true>(&ths, &tbuf, (0, 0), &ext.with_max_value(5)), Err(BHE::HeaderSecurity(TooLarge)));

        // Extended CONNECT MUST NOT be silently downgraded to raw TCP HTTP/1.1 CONNECT!
        let (ebuf, ehs) = mk(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/chat"), (b":authority", b"server.example.com")]);
        let ehead = validate_request::<false, true>(&ehs, &ebuf, (0, 0), &ext).unwrap();
        let mut h1 = Vec::new();
        assert_eq!(binary_http::write_http1_request_head(&ehead, &ehs[ehead.regular_start..], &ebuf, &mut h1), Err(BHE::InvalidPseudoHeader));
        assert_eq!(binary_http::write_http1_request(ehead.method, ehead.authority, ehead.path, ehead.host, &ehs[ehead.regular_start..], &ebuf, &mut h1), Err(BHE::InvalidPseudoHeader));
        assert!(h1.is_empty());

        // Plain CONNECT with valid host:port translates cleanly; plain CONNECT without port or bad host is rejected.
        let chead = validate_request::<false, true>(&chs, &cbuf, (0, 0), &ext).unwrap();
        binary_http::write_http1_request_head(&chead, &chs[chead.regular_start..], &cbuf, &mut h1).unwrap();
        assert_eq!(h1, b"CONNECT a.example:443 HTTP/1.1\r\nhost: a.example:443\r\n\r\n");
        let (bad_cbuf, bad_chs) = mk(&[(b":method", b"CONNECT"), (b":authority", b"a.example")]);
        let mut h1_bad = Vec::new();
        assert_eq!(binary_http::write_http1_request(bad_chs[0].value, Some(bad_chs[1].value), None, None, &[], &bad_cbuf, &mut h1_bad), Err(BHE::HeaderSecurity(MalformedHost)));
        let (bad_hbuf, bad_hhs) = mk(&[(b":method", b"CONNECT"), (b":authority", b"0177.0.0.1:443")]);
        assert_eq!(binary_http::write_http1_request(bad_hhs[0].value, Some(bad_hhs[1].value), None, None, &[], &bad_hbuf, &mut h1_bad), Err(BHE::HeaderSecurity(MalformedHost)));
    }

    #[test] fn binary_http_ssrf_hosts_spans_and_full_coverage() {
        use binary_http::{http1_target_to_path, is_forbidden_header_name, response_framing, validate_request, validate_response, validate_trailers, write_http1_response, BinaryHttpError as BHE, BodyTracker, BodyTrackerError, Framing};
        let mk = |pairs: &[(&[u8], &[u8])]| {
            let (mut buf, mut hs) = (Vec::new(), Vec::with_capacity(pairs.len()));
            for &(n, v) in pairs {
                let no = buf.len() as u32; buf.extend_from_slice(n);
                let vo = buf.len() as u32; buf.extend_from_slice(v);
                hs.push(hdr(no, n.len() as u32, vo, v.len() as u32));
            }
            (buf, hs)
        };
        let cfg = SecureConfig::default();
        let label64 = [[b'a'; 64].as_slice(), b".com"].concat();
        let host256 = [[b'a'; 63].as_slice(), b".", &[b'b'; 63], b".", &[b'c'; 63], b".", &[b'd'; 64]].concat();
        for bad_host in [
            b"0177.0.0.1".as_slice(), b"0x7f.0.0.1", b"0x7f000001", b"2130706433", b"127.1", b"127.0.1",
            b"127.0.0.01", b"example.123", b"foo.999", b"a.0x10", label64.as_slice(), host256.as_slice(),
        ] {
            let (buf_a, hs_a) = mk(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", bad_host)]);
            assert_eq!(validate_request::<false, true>(&hs_a, &buf_a, (0, 0), &cfg), Err(BHE::HeaderSecurity(MalformedHost)), "authority should reject {}", String::from_utf8_lossy(bad_host));
            let (buf_h, hs_h) = mk(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"host", bad_host)]);
            assert_eq!(validate_request::<false, true>(&hs_h, &buf_h, (0, 0), &cfg), Err(BHE::HeaderSecurity(MalformedHost)), "host should reject {}", String::from_utf8_lossy(bad_host));
        }
        // Out-of-bounds spans must return Parse(Invalid), never panic.
        let oob = [hdr(999, 4, 0, 1)];
        assert_eq!(validate_request::<false, true>(&oob, b"abc", (0, 0), &cfg), Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))));
        assert_eq!(validate_response::<false>(&oob, b"abc", (0, 0), &cfg), Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))));
        assert_eq!(validate_trailers::<false>(&oob, b"abc", (0, 0), &cfg), Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))));

        // Response & trailers & BodyTracker & HTTP/1.1 helpers.
        let (rbuf, rhs) = mk(&[(b":status", b"200"), (b"content-length", b"5"), (b"x-a", b"1")]);
        let rh = validate_response::<false>(&rhs, &rbuf, (0, 0), &cfg).unwrap();
        assert_eq!((rh.status, rh.content_length, response_framing(rh.status, rh.content_length, RequestMethod::Other), response_framing(rh.status, rh.content_length, RequestMethod::Head), response_framing(200, Some(5), RequestMethod::Connect)), (200, Some(5), Framing::ContentLength(5), Framing::NoBody, Framing::NoBody));
        let mut out = Vec::new();
        write_http1_response(rh.status, &rhs[rh.regular_start..], &rbuf, &mut out);
        assert_eq!(out, b"HTTP/1.1 200 \r\ncontent-length: 5\r\nx-a: 1\r\n\r\n");
        let (tbuf, ths) = mk(&[(b"x-checksum", b"abc")]);
        assert!(validate_trailers::<false>(&ths, &tbuf, (0, 0), &cfg).is_ok());
        let (btbuf, bths) = mk(&[(b"host", b"a.com")]);
        assert_eq!(validate_trailers::<false>(&bths, &btbuf, (0, 0), &cfg), Err(BHE::ForbiddenHeader));
        assert!(is_forbidden_header_name(b"connection") && is_forbidden_header_name(b"transfer-encoding") && !is_forbidden_header_name(b"x-ok"));
        assert_eq!(http1_target_to_path(b"http://a.com/p?q=1"), (b"".as_slice(), b"/p?q=1".as_slice()));
        assert_eq!(http1_target_to_path(b"http://a.com?q=1"), (b"/".as_slice(), b"?q=1".as_slice()));
        assert_eq!(http1_target_to_path(b"http://a.com"), (b"/".as_slice(), b"".as_slice()));
        let mut bt = BodyTracker::new(Some(4), 10).unwrap();
        assert!(bt.push(2).is_ok() && bt.push(2).is_ok() && bt.finish().is_ok());
        assert_eq!(bt.push(1), Err(BodyTrackerError::ContentLengthMismatch));
        assert_eq!(BodyTracker::new(Some(11), 10).err(), Some(BodyTrackerError::BodyTooLarge));
    }

    #[test] fn te_whitespace_expect_101_and_method_response_framing() {
        let cfg = SecureConfig::default();
        // Consistent TE OWS handling whether allow_te_list is false or true.
        for v in [b"chunked".as_slice(), b" chunked ", b"\tCHUNKED\t", b"  ChUnKeD\t "] {
            assert!(te_chunked(v, false) && te_chunked(v, true));
        }
        for v in [b"".as_slice(), b"   ", b"\t", b"gzip", b" gzip ", b"chunked, chunked"] {
            assert!(!te_chunked(v, false) && !te_chunked(v, true));
        }
        // Expect: 100-continue classification across strict, preparsed, and FramingState.
        for raw in [
            b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n".as_slice(),
            b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nEXPECT:  100-CONTINUE \r\n\r\n",
        ] {
            let (m1, m2, m3) = (req(raw, &cfg, 1, false).unwrap(), req(raw, &cfg, 1, true).unwrap(), feed(raw, &cfg, 1, None).unwrap());
            assert!(m1.has_expect_100_continue() && m2.has_expect_100_continue() && m3.has_expect_100_continue());
            let o = SecureOutcome::_from_meta(raw.len(), sp(0, 4), sp(5, 3), 1, 3, m1);
            assert!(o.has_expect_100_continue());
            parity(raw, 1, &cfg);
        }
        for raw in [
            b"POST /up HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nExpect: something-else\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n",
        ] {
            let (m1, m2, m3) = (req(raw, &cfg, 1, false).unwrap(), req(raw, &cfg, 1, true).unwrap(), feed(raw, &cfg, 1, None).unwrap());
            assert!(!m1.has_expect_100_continue() && !m2.has_expect_100_continue() && !m3.has_expect_100_continue());
        }
        // 101 keep-alive & method-aware ResponseFraming (HEAD, CONNECT, Other).
        let m101 = resp(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", &cfg, 1, Some(101), false).unwrap();
        let o101 = SecureResponseOutcome::_from_meta(76, 1, 101, sp(13, 2), 2, m101);
        assert!(!m101.should_keep_alive_response(1, Some(101)));
        assert!(!m101.should_keep_alive_response_for_method(1, Some(101), RequestMethod::Other));
        assert!(!o101.should_keep_alive_for_method(RequestMethod::Other));
        assert_eq!(o101.response_framing(RequestMethod::Other), ResponseFraming::NoBody);

        let m200_cl = resp(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", &cfg, 1, Some(200), false).unwrap();
        let o200_cl = SecureResponseOutcome::_from_meta(39, 1, 200, sp(13, 2), 1, m200_cl);
        assert_eq!(o200_cl.response_framing(RequestMethod::Other), ResponseFraming::ContentLength(10));
        assert_eq!(o200_cl.response_framing(RequestMethod::Head), ResponseFraming::NoBody);
        assert_eq!(o200_cl.response_framing(RequestMethod::Connect), ResponseFraming::NoBody);
        assert!(o200_cl.should_keep_alive_for_method(RequestMethod::Other));
        assert!(o200_cl.should_keep_alive_for_method(RequestMethod::Head));
        assert!(!o200_cl.should_keep_alive_for_method(RequestMethod::Connect));

        let m200_eof = resp(b"HTTP/1.1 200 OK\r\n\r\n", &cfg, 1, Some(200), false).unwrap();
        let o200_eof = SecureResponseOutcome::_from_meta(19, 1, 200, sp(13, 2), 0, m200_eof);
        assert_eq!(o200_eof.response_framing(RequestMethod::Other), ResponseFraming::CloseDelimited);
        assert_eq!(o200_eof.response_framing(RequestMethod::Head), ResponseFraming::NoBody);
        assert!(!o200_eof.should_keep_alive_for_method(RequestMethod::Other));
        assert!(o200_eof.should_keep_alive_for_method(RequestMethod::Head));

        let m200_ch = resp(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg, 1, Some(200), false).unwrap();
        assert_eq!(m200_ch.response_framing(Some(200), RequestMethod::Other), ResponseFraming::Chunked);
        assert_eq!(m200_ch.response_framing(Some(200), RequestMethod::Head), ResponseFraming::NoBody);
        assert_eq!(m200_cl.response_framing(Some(403), RequestMethod::Connect), ResponseFraming::ContentLength(10));
        assert!(m200_cl.should_keep_alive_response_for_method(1, Some(403), RequestMethod::Connect));
    }

    #[test] fn huffman_and_prefixed_int_and_shared_tables() {
        use huffman::{huffman_decode, huffman_decode_into_slice, huffman_encode, huffman_encode_into_slice, huffman_encode_shorter, huffman_encoded_len, HuffmanError};
        use prefixed_int::{decode, encode, encoded_len, PrefixedIntError};

        // Shared TOKEN_MAP / HEX_LUT
        assert_eq!(TOKEN_MAP, TE_TOKEN_CHARS);
        assert_eq!((HEX_LUT[b'0' as usize], HEX_LUT[b'a' as usize], HEX_LUT[b'F' as usize], HEX_LUT[b'g' as usize]), (0, 10, 15, 0xFF));

        // Huffman round-trips across empty, short, medium, long, and high-byte inputs
        let long_ascii = b"https://api.example.com/v1/resources/items?page=1&limit=100&sort=desc&filter=active&token=abcdef0123456789".repeat(3);
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        for input in [b"".as_slice(), b"a", b"www.example.com", b"no-cache", b"custom-key", b"/sample/path", long_ascii.as_slice(), all_bytes.as_slice()] {
            let mut enc = Vec::new();
            huffman_encode(input, &mut enc);
            assert_eq!(enc.len(), huffman_encoded_len(input));
            let mut slice_buf = vec![0u8; enc.len()];
            assert_eq!(huffman_encode_into_slice(input, &mut slice_buf), Some(enc.len()));
            assert_eq!(slice_buf, enc);
            let mut dec = Vec::new();
            huffman_decode(&enc, &mut dec, input.len() + 16).unwrap();
            assert_eq!(dec, input);
            let mut dec_slice = vec![0u8; input.len()];
            assert_eq!(huffman_decode_into_slice(&enc, &mut dec_slice), Ok(input.len()));
            assert_eq!(dec_slice, input);
        }
        let mut shorter = Vec::new();
        assert!(huffman_encode_shorter(b"www.example.com", &mut shorter).is_some());
        let before = shorter.len();
        assert_eq!(huffman_encode_shorter(&[0u8; 8], &mut shorter), None);
        assert_eq!(shorter.len(), before);
        // Huffman errors: EOS, bad padding, >7 padding bits, OutputTooLarge
        let mut err_out = Vec::new();
        assert_eq!(huffman_decode(&[0xff, 0xff, 0xff, 0xff], &mut err_out, 64), Err(HuffmanError::InvalidCode));
        assert_eq!(huffman_decode(&[0xff], &mut err_out, 64), Err(HuffmanError::InvalidCode));
        let mut enc_ex = Vec::new();
        huffman_encode(b"www.example.com", &mut enc_ex);
        assert_eq!(huffman_decode(&enc_ex, &mut err_out, 4), Err(HuffmanError::OutputTooLarge));
        assert!(err_out.is_empty());

        // Prefixed int RFC 7541 Appendix C.1 vectors & edge cases
        let mut buf = Vec::new();
        encode(10, 5, 0x00, &mut buf);
        assert_eq!(buf, [10]);
        assert_eq!(decode(&buf, 5), Ok((10, 1)));
        buf.clear();
        encode(1337, 5, 0x00, &mut buf);
        assert_eq!(buf, [31, 154, 10]);
        assert_eq!(decode(&buf, 5), Ok((1337, 3)));
        buf.clear();
        encode(42, 8, 0x00, &mut buf);
        assert_eq!(buf, [42]);
        assert_eq!(decode(&buf, 8), Ok((42, 1)));
        for bits in 1u8..=8 {
            let mask = ((1u16 << bits) - 1) as u64;
            for val in [0, 1, mask.saturating_sub(1), mask, mask + 1, 127, 128, 16384, u32::MAX as u64, u64::MAX] {
                buf.clear();
                encode(val, bits, 0, &mut buf);
                assert_eq!(buf.len(), encoded_len(val, bits));
                assert_eq!(decode(&buf, bits), Ok((val, buf.len())));
            }
        }
        assert_eq!(decode(&[], 5), Err(PrefixedIntError::Incomplete));
        assert_eq!(decode(&[0x1f], 5), Err(PrefixedIntError::Incomplete));
        assert_eq!(decode(&[0x1f, 0x80], 5), Err(PrefixedIntError::Incomplete));
        assert_eq!(decode(&[0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02], 5), Err(PrefixedIntError::Overflow));
        assert_eq!(decode(&[0x00], 0), Err(PrefixedIntError::Overflow));
        assert_eq!(decode(&[0x00], 9), Err(PrefixedIntError::Overflow));
        assert!(!format!("{}", PrefixedIntError::Incomplete).is_empty() && !format!("{}", PrefixedIntError::Overflow).is_empty());
    }
);
