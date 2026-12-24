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
    fn mk_pairs(pairs: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<Header>) {
        let (mut buf, mut hs) = (Vec::new(), Vec::with_capacity(pairs.len()));
        for &(n, v) in pairs {
            let no = buf.len() as u32; buf.extend_from_slice(n);
            let vo = buf.len() as u32; buf.extend_from_slice(v);
            hs.push(hdr(no, n.len() as u32, vo, v.len() as u32));
        }
        (buf, hs)
    }
    fn vreq(pairs: &[(&[u8], &[u8])], cfg: &SecureConfig) -> Result<binary_http::BinaryRequestHead, binary_http::BinaryHttpError> {
        let (b, h) = mk_pairs(pairs); binary_http::validate_request::<false, true>(&h, &b, (0, 0), cfg)
    }
    fn vresp(pairs: &[(&[u8], &[u8])], cfg: &SecureConfig) -> Result<binary_http::BinaryResponseHead, binary_http::BinaryHttpError> {
        let (b, h) = mk_pairs(pairs); binary_http::validate_response::<false>(&h, &b, (0, 0), cfg)
    }
    fn vtrail(pairs: &[(&[u8], &[u8])], cfg: &SecureConfig) -> Result<(), binary_http::BinaryHttpError> {
        let (b, h) = mk_pairs(pairs); binary_http::validate_trailers::<false>(&h, &b, (0, 0), cfg)
    }
    fn vreq_static(pairs: &[(&[u8], &[u8])], cfg: &SecureConfig) -> Result<binary_http::BinaryRequestHead, binary_http::BinaryHttpError> {
        let (b, h) = mk_pairs(pairs); binary_http::validate_request::<true, true>(&h, &b, (u64::MAX, u64::MAX), cfg)
    }
    fn with_sink<const N: usize, R>(f: impl FnOnce(&mut SliceSink<'_>) -> R) -> (R, Vec<u8>) {
        let mut buf = [0u8; N]; let mut s = SliceSink::new(&mut buf); let r = f(&mut s); (r, s.as_slice().to_vec())
    }
    struct NoClaimSink { buf: Vec<u8>, cap: usize }
    impl ByteSink for NoClaimSink {
        fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> { if self.buf.len() >= self.cap { return Err(SinkOverflow); } self.buf.push(byte); Ok(()) }
        fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> { if self.buf.len() + bytes.len() > self.cap { return Err(SinkOverflow); } self.buf.extend_from_slice(bytes); Ok(()) }
        fn len(&self) -> usize { self.buf.len() }
        fn truncate(&mut self, len: usize) { self.buf.truncate(len); }
    }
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
        for &h in &hs { f.header(r, h.name, h.value, ver, true); o.headers_no_underscores(r, &[h], ver); }
        b.headers_no_underscores(r, &hs, ver);
        let exp = f.finish(r, m0, p0, ver, None);
        assert_eq!((o.error(), b.error(), o.finish(r, m0, p0, ver, None), b.finish(r, m0, p0, ver, None)), (f.error(), f.error(), exp, exp));
    }

    #[test] fn host_target_and_method_matrix() {
        let (c, br, am) = (SecureConfig::default(), SecureConfig::default().with_allow_browser_target(true), SecureConfig::default().with_allow_any_method(true));
        let r1 = |x: &[u8]| req(x, &c, 1, false);
        let ok_h = b"a a.b api.io localhost example.com dead.beef sub-1.Example.COM api-v2.internal.service.example.com 123.example.com example.123.com 3com.example example.3com a1.example a.b-c.d1 a. example.com. example.com.:80 example.com.: a.com: example.com:80 example.com:0 example.com:65535 example.com:8080 a:80 www.kittyhell.com www.kittyhell.com:8080 a2345678901234567 a2345678.b12345678 sub.domain.example.com sub12.domain.example.com:443 0.0.0.0 0.0.0.0:0 1.2.3.4 1.2.3.4:8080 10.0.0.1:00080 127.0.0.1 127.0.0.1: 127.0.0.1:80 127.0.0.1:65535 255.255.255.255:65535 [::] [::1] [::1]: [::1]:443 [::1]:65535 [2001:db8::1] [2001:db8:85a3:0:0:8a2e:370:7334]:8080 [1:2:3:4:5:6:7:8] [1:2:3:4:5:6::7] [fe80::1]:8080 [::ffff:192.0.2.1]:443 foo_bar.example.com foo~bar.example.com foo%20bar.example.com foo%2Fbar.com:8080";
        let bad_h = b". .. .example.com example..com example.com.. .:80 ..:80 example..com:80 : :80 example.com:65536 example.com:99999 example.com:000080 example.com:abc example.com:80a a:b:80 example.com::80 0 01 0177.0.0.1 0177.0.0.1. 0177.0.0.1:80 127.0.0.01 127.00.0.1:80 018.0.0.1 0x7f.0.0.1 0x7f000001 0x7f.1 2130706433 127.1 127.0.1 1.2.3:80 1.2.3.4. 1.2.3.4.: 127.0.0.1. 127.0.0.1.:8090 127.0.0.256 1.2.3.256:80 256.1.1.1 1a.2.3.4 1.2.3.4.5:80 example.123 example.123. example.123:80 foo.999 123.example.456 a.0x7f example.0x10 a2345678.012345678 a23456789012345..a a234567890123456..cdefgh a23456789012345/example 127.0.0.1:65536 127.0.0.1:000080 127.0.0.1:80:90 127.0.0.1..:80 999999999999999999999 1.2.3.99999999999999:80 [::ffff:01.2.3.4] [::ffff:0177.0.0.1] [::ffff:0177.0.0.1]:8080 [::ffff:127.0.0.01] [::ffff:00.0.0.0] [::ffff:1.2.3.99999999999999] [ ] [] [::1 ::1] [::1]x [::1]:65536 [::1]:abc [::1%eth0] [::1%25eth0] [:::1] [::1:] [:1::] [1::2::3] [2001:db8::gggg] [2001:db8::12345] [1:2:3:4:5:6:7] [1:2:3:4:5:6:7::8] [1:2:3:4:5:6:7:8::] [::1:2:3:4:5:6:7:8] [1:2:3:4:5:6:7:8:9] [::ffff:192.0.2.256] [::ffff:192.0.2.1:80] example.com/path example.com?q=1 example.com#frag user@example.com example.com\\foo foo[bar].com foo]bar.com foo%2.com foo%zz.com foo%.com foo%00.com foo%0d.com foo%0a.com foo%1f.com foo%7f.com";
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
        for (raw, exp) in [(b"CoNnEcT /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), None), (b"CoNnEcT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", Some(MalformedRequestTarget)), (b"CONNECT /x HTTP/1.1\r\nHost: a.com\r\n\r\n", Some(MalformedRequestTarget)), (b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", Some(UnexpectedBody)), (b"CONNEC /x HTTP/1.1\r\nHost: a.com\r\n\r\n", None), (b"CONNECTX /x HTTP/1.1\r\nHost: a.com\r\n\r\n", None)] {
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
        ];
        for h in k8s_ok { assert!(host_valid(h), "expected valid host: {}", String::from_utf8_lossy(h)); }
        assert!(!host_valid(b"127.0.0.1.:8090") && !host_valid(b"127.0.0.1."));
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
        fr2.headers_no_underscores(base, &[hdr(0, 0, 0, 1)], 1);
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
        let (def, ext) = (SecureConfig::default(), SecureConfig::default().with_allow_extended_connect(true));
        for (pairs, want_proto) in [
            (&[(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/chat"), (b":authority", b"server.example.com")][..], b"websocket".as_slice()),
            (&[(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":path", b"/wt?room=1"), (b":authority", b"wt.example.com:443"), (b"host", b"wt.example.com:443")], b"webtransport"),
            (&[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":path", b"/.well-known/masque/udp/192.0.2.6/443/"), (b":authority", b"proxy.example.org")], b"connect-udp"),
        ] {
            let (buf, hs) = mk_pairs(pairs);
            assert_eq!(validate_request::<false, true>(&hs, &buf, (0, 0), &def), Err(BHE::InvalidPseudoHeader));
            let head = validate_request::<false, true>(&hs, &buf, (0, 0), &ext).unwrap();
            assert_eq!(head.protocol.map(|s| s.as_slice(&buf)), Some(want_proto));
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

        // Extended CONNECT MUST NOT be silently downgraded to raw TCP HTTP/1.1 CONNECT!
        let (ebuf, ehs) = mk_pairs(&[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"https"), (b":path", b"/chat"), (b":authority", b"server.example.com")]);
        let ehead = validate_request::<false, true>(&ehs, &ebuf, (0, 0), &ext).unwrap();
        let (r1, w1) = with_sink::<256, _>(|s| binary_http::write_http1_request_head(&ehead, &ehs[ehead.regular_start..], &ebuf, s));
        let (r2, w2) = with_sink::<256, _>(|s| binary_http::write_http1_request(ehead.method, ehead.authority, ehead.path, ehead.host, &ehs[ehead.regular_start..], &ebuf, s));
        th!(eq (r1, w1.is_empty()) => (Err(BHE::InvalidPseudoHeader), true); (r2, w2.is_empty()) => (Err(BHE::InvalidPseudoHeader), true););

        // Plain CONNECT with valid host:port translates cleanly; plain CONNECT without port or bad host is rejected.
        let chead = validate_request::<false, true>(&chs, &cbuf, (0, 0), &ext).unwrap();
        let (rc, wc) = with_sink::<256, _>(|s| binary_http::write_http1_request_head(&chead, &chs[chead.regular_start..], &cbuf, s));
        assert_eq!((rc, wc.as_slice()), (Ok(()), b"CONNECT a.example:443 HTTP/1.1\r\nhost: a.example:443\r\n\r\n".as_slice()));
        for bad_auth in [b"a.example".as_slice(), b"0177.0.0.1:443"] {
            let (bb, bh) = mk_pairs(&[(b":method", b"CONNECT"), (b":authority", bad_auth)]);
            assert_eq!(with_sink::<128, _>(|s| binary_http::write_http1_request(bh[0].value, Some(bh[1].value), None, None, &[], &bb, s)).0, Err(BHE::HeaderSecurity(MalformedHost)));
        }
    }

    #[test] fn binary_http_ssrf_hosts_spans_and_full_coverage() {
        use binary_http::{http1_target_to_path, is_forbidden_header_name, response_framing, validate_request, validate_response, validate_trailers, write_http1_response, BinaryHttpError as BHE, BodyTracker, BodyTrackerError, Framing};
        let cfg = SecureConfig::default();
        let label64 = [[b'a'; 64].as_slice(), b".com"].concat();
        let host256 = [[b'a'; 63].as_slice(), b".", &[b'b'; 63], b".", &[b'c'; 63], b".", &[b'd'; 64]].concat();
        for bad_host in [
            b"0177.0.0.1".as_slice(), b"0x7f.0.0.1", b"0x7f000001", b"2130706433", b"127.1", b"127.0.1",
            b"127.0.0.01", b"example.123", b"foo.999", b"a.0x10", label64.as_slice(), host256.as_slice(),
        ] {
            assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", bad_host)], &cfg), Err(BHE::HeaderSecurity(MalformedHost)));
            assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"host", bad_host)], &cfg), Err(BHE::HeaderSecurity(MalformedHost)));
        }
        let oob = [hdr(999, 4, 0, 1)];
        th!(eq validate_request::<false, true>(&oob, b"abc", (0, 0), &cfg) => Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))); validate_response::<false>(&oob, b"abc", (0, 0), &cfg) => Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))); validate_trailers::<false>(&oob, b"abc", (0, 0), &cfg) => Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))););

        let (rbuf, rhs) = mk_pairs(&[(b":status", b"200"), (b"content-length", b"5"), (b"x-a", b"1")]);
        let rh = validate_response::<false>(&rhs, &rbuf, (0, 0), &cfg).unwrap();
        assert_eq!((rh.status, rh.content_length, response_framing(rh.status, rh.content_length, RequestMethod::Other), response_framing(rh.status, rh.content_length, RequestMethod::Head), response_framing(200, Some(5), RequestMethod::Connect)), (200, Some(5), Framing::ContentLength(5), Framing::NoBody, Framing::NoBody));
        let (r_ok, w_ok) = with_sink::<128, _>(|s| write_http1_response(rh.status, &rhs[rh.regular_start..], &rbuf, s));
        assert_eq!((r_ok, w_ok.as_slice()), (Ok(()), b"HTTP/1.1 200 \r\ncontent-length: 5\r\nx-a: 1\r\n\r\n".as_slice()));
        assert_eq!(with_sink::<8, _>(|s| write_http1_response(rh.status, &rhs[rh.regular_start..], &rbuf, s)).0, Err(BHE::BufferTooSmall));
        assert!(vtrail(&[(b"x-checksum", b"abc")], &cfg).is_ok());
        assert_eq!(vtrail(&[(b"host", b"a.com")], &cfg), Err(BHE::ForbiddenHeader));
        assert!(is_forbidden_header_name(b"connection") && is_forbidden_header_name(b"transfer-encoding") && !is_forbidden_header_name(b"x-ok"));
        th!(eq http1_target_to_path(b"http://a.com/p?q=1") => (b"".as_slice(), b"/p?q=1".as_slice()); http1_target_to_path(b"http://a.com?q=1") => (b"/".as_slice(), b"?q=1".as_slice()); http1_target_to_path(b"http://a.com") => (b"/".as_slice(), b"".as_slice()););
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
        use huffman::{huffman_decode_into_slice, huffman_encode_into, huffman_encode_into_slice, huffman_encode_shorter, huffman_encoded_len, HuffmanError};
        use prefixed_int::{decode, encode_into, encoded_len, PrefixedIntError};

        // Shared TOKEN_MAP / HEX_LUT
        assert_eq!(TOKEN_MAP, TE_TOKEN_CHARS);
        assert_eq!((HEX_LUT[b'0' as usize], HEX_LUT[b'a' as usize], HEX_LUT[b'F' as usize], HEX_LUT[b'g' as usize]), (0, 10, 15, 0xFF));

        // Huffman round-trips across empty, short, medium, long, and high-byte inputs using stack SliceSink
        let long_ascii = b"https://api.example.com/v1/resources/items?page=1&limit=100&sort=desc&filter=active&token=abcdef0123456789".repeat(3);
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        for input in [b"".as_slice(), b"a", b"www.example.com", b"no-cache", b"custom-key", b"/sample/path", long_ascii.as_slice(), all_bytes.as_slice()] {
            let mut enc_arr = vec![0u8; huffman_encoded_len(input) + 8];
            let mut sink = SliceSink::new(&mut enc_arr);
            huffman_encode_into(input, &mut sink).unwrap();
            let enc = sink.as_slice().to_vec();
            assert_eq!(enc.len(), huffman_encoded_len(input));
            let mut slice_buf = vec![0u8; enc.len()];
            assert_eq!(huffman_encode_into_slice(input, &mut slice_buf), Some(enc.len()));
            assert_eq!(slice_buf, enc);
            let mut dec_slice = vec![0u8; input.len()];
            assert_eq!(huffman_decode_into_slice(&enc, &mut dec_slice), Ok(input.len()));
            assert_eq!(dec_slice, input);
            #[cfg(feature = "alloc")]
            {
                let mut vec_enc = Vec::new();
                huffman::huffman_encode(input, &mut vec_enc);
                assert_eq!(vec_enc, enc);
                let mut dec = Vec::new();
                huffman::huffman_decode(&enc, &mut dec, input.len() + 16).unwrap();
                assert_eq!(dec, input);
            }
        }
        let mut shorter_arr = [0u8; 64];
        let mut shorter = SliceSink::new(&mut shorter_arr);
        assert!(huffman_encode_shorter(b"www.example.com", &mut shorter).is_some());
        let before = shorter.len();
        assert_eq!(huffman_encode_shorter(&[0u8; 8], &mut shorter), None);
        assert_eq!(shorter.len(), before);
        // Huffman errors: EOS, bad padding, >7 padding bits, OutputTooLarge
        let mut err_slice = [0u8; 64];
        assert_eq!(huffman_decode_into_slice(&[0xff, 0xff, 0xff, 0xff], &mut err_slice), Err(HuffmanError::InvalidCode));
        assert_eq!(huffman_decode_into_slice(&[0xff], &mut err_slice), Err(HuffmanError::InvalidCode));
        let mut enc_ex_arr = [0u8; 32];
        let mut enc_ex_sink = SliceSink::new(&mut enc_ex_arr);
        huffman_encode_into(b"www.example.com", &mut enc_ex_sink).unwrap();
        let mut small_dec = [0u8; 4];
        assert_eq!(huffman_decode_into_slice(enc_ex_sink.as_slice(), &mut small_dec), Err(HuffmanError::OutputTooLarge));
        #[cfg(feature = "alloc")]
        {
            let mut err_out = Vec::new();
            assert_eq!(huffman::huffman_decode(&[0xff, 0xff, 0xff, 0xff], &mut err_out, 64), Err(HuffmanError::InvalidCode));
            assert_eq!(huffman::huffman_decode(enc_ex_sink.as_slice(), &mut err_out, 4), Err(HuffmanError::OutputTooLarge));
            assert!(err_out.is_empty());
        }

        // Prefixed int RFC 7541 Appendix C.1 vectors & edge cases via SliceSink (and Vec under alloc)
        let mut arr = [0u8; 16];
        let mut s = SliceSink::new(&mut arr);
        encode_into(10, 5, 0x00, &mut s).unwrap();
        assert_eq!(s.as_slice(), [10]);
        assert_eq!(decode(s.as_slice(), 5), Ok((10, 1)));
        s.clear();
        encode_into(1337, 5, 0x00, &mut s).unwrap();
        assert_eq!(s.as_slice(), [31, 154, 10]);
        assert_eq!(decode(s.as_slice(), 5), Ok((1337, 3)));
        s.clear();
        encode_into(42, 8, 0x00, &mut s).unwrap();
        assert_eq!(s.as_slice(), [42]);
        assert_eq!(decode(s.as_slice(), 8), Ok((42, 1)));
        for bits in 1u8..=8 {
            let mask = ((1u16 << bits) - 1) as u64;
            for val in [0, 1, mask.saturating_sub(1), mask, mask + 1, 127, 128, 16384, u32::MAX as u64, u64::MAX] {
                s.clear();
                encode_into(val, bits, 0, &mut s).unwrap();
                assert_eq!(s.len(), encoded_len(val, bits));
                assert_eq!(decode(s.as_slice(), bits), Ok((val, s.len())));
                #[cfg(feature = "alloc")]
                {
                    let mut v = Vec::new();
                    prefixed_int::encode(val, bits, 0, &mut v);
                    assert_eq!(v.as_slice(), s.as_slice());
                }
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

    #[test] fn relocated_swar_host_value_and_trim_parity() {
        let value_control_free_scalar = |s: &[u8]| s.iter().all(|&b| (b == 9 || b > 31) && b != 127);
        let is_unres = |b: u8| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=');
        let hex2_ok = |s: &[u8], i: usize| s.get(i + 1..i + 3).is_some_and(|x| (HEX_LUT[x[0] as usize] | HEX_LUT[x[1] as usize]) != 0xFF);
        let parse_port = |p: &[u8]| p.is_empty() || (p.len() <= 5 && parse_content_length(p).is_some_and(|n| n <= 65_535));
        let ipv4_emb = |s: &[u8]| { let mut n = 0; (7..=15).contains(&s.len()) && s.split(|&b| b == b'.').all(|p| { n += 1; (1..=3).contains(&p.len()) && (p.len() == 1 || p[0] != b'0') && parse_content_length(p).is_some_and(|v| v <= 255) }) && n == 4 };
        let ipv6_valid = |s: &[u8]| {
            if s.is_empty() || s.contains(&b'%') { return false; }
            let (l, r) = s.windows(2).position(|w| w == b"::").map_or((s, None), |p| (&s[..p], Some(&s[p + 2..])));
            if r.is_some_and(|x| x.windows(2).any(|w| w == b"::")) { return false; }
            let mut g = 0usize;
            for (i, h) in [Some(l), r].into_iter().enumerate() {
                let Some(h) = h.filter(|x| !x.is_empty()) else { continue };
                let (lh, mut it) = (i == 1 || r.is_none(), h.split(|&b| b == b':').peekable());
                while let Some(seg) = it.next() {
                    let v4 = lh && it.peek().is_none() && seg.contains(&b'.');
                    g += if v4 && ipv4_emb(seg) { 2 } else if !v4 && (1..=4).contains(&seg.len()) && seg.iter().all(u8::is_ascii_hexdigit) { 1 } else { return false };
                }
            }
            if r.is_some() { g < 8 } else { g == 8 }
        };
        let ref_ip_part = |p: &[u8]| -> Option<(u64, bool)> {
            let (r, d, dec) = if p.len() >= 2 && p[0] == b'0' && (p[1] | 0x20) == b'x' { (16u32, &p[2..], false) } else if p.len() > 1 && p[0] == b'0' { (8, p, false) } else { (10, p, true) };
            (!d.is_empty()).then(|| d.iter().try_fold(0u64, |v, &b| v.checked_mul(r as u64)?.checked_add((b as char).to_digit(r)? as u64)).map(|v| (v, dec))).flatten()
        };
        let ref_host_valid = |v: &[u8]| -> bool {
            if v.is_empty() || v.len() > 255 || !v.iter().all(|&b| is_unres(b) || matches!(b, b'%' | b':' | b'[' | b']')) { return false; }
            if v[0] == b'[' { let Some(c) = v.iter().position(|&b| b == b']').filter(|&c| c > 1) else { return false }; return ipv6_valid(&v[1..c]) && (c + 1 == v.len() || (v[c + 1] == b':' && parse_port(&v[c + 2..]))); }
            if v.iter().any(|&b| b == b'[' || b == b']') { return false; }
            let (h, p) = v.iter().position(|&b| b == b':').map_or((v, None), |c| (&v[..c], Some(&v[c + 1..])));
            if p.is_some_and(|x| x.contains(&b':') || !parse_port(x)) || h.is_empty() { return false; }
            let has_trailing_dot = h.len() > 1 && h[h.len() - 1] == b'.';
            let h = if has_trailing_dot { &h[..h.len() - 1] } else { h };
            let parts: Vec<&[u8]> = h.split(|&b| b == b'.').collect();
            if let Some(ps) = (parts.len() <= 4 && !parts.iter().any(|x| x.is_empty())).then(|| parts.iter().map(|x| ref_ip_part(x)).collect::<Option<Vec<_>>>()).flatten() {
                let (n, all_dec) = (ps.len(), ps.iter().all(|x| x.1));
                if ps[..n - 1].iter().all(|x| x.0 <= 255) && ps[n - 1].0 < 256u64.pow((5 - n) as u32) && !(n == 4 && all_dec) { return false; }
            }
            let last = *parts.last().unwrap();
            let ok4 = !has_trailing_dot && parts.len() == 4 && parts.iter().all(|x| (1..=3).contains(&x.len()) && x.iter().all(u8::is_ascii_digit) && (x.len() == 1 || x[0] != b'0') && x.iter().fold(0u32, |a, &b| a * 10 + (b - b'0') as u32) <= 255);
            if (ref_ip_part(last).is_some() || (!last.is_empty() && last.iter().all(u8::is_ascii_digit)) || (last.len() >= 2 && last[0] == b'0' && (last[1] | 0x20) == b'x')) && !ok4 { return false; }
            parts.iter().all(|l| (1..=63).contains(&l.len()) && { let mut i = 0; while i < l.len() { i += if l[i] == b'%' { if !hex2_ok(l, i) { return false; } let v = (HEX_LUT[l[i + 1] as usize] << 4) | HEX_LUT[l[i + 2] as usize]; if v < 0x20 || v == 0x7f { return false; } 3 } else { 1 }; } true })
        };
        for len in 1..=65usize { let mut h = vec![b'a'; len]; assert_eq!(host_valid(&h), ref_host_valid(&h)); h[len - 1] = b'.'; assert_eq!(host_valid(&h), ref_host_valid(&h)); }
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
        let mut next = || { st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (st >> 33) as usize };
        let iters = if cfg!(debug_assertions) { 4_000 } else { 80_000 };
        for _ in 0..iters { let h: Vec<u8> = (0..next() % 110).map(|_| chars[next() % chars.len()]).collect(); assert_eq!(host_valid(&h), ref_host_valid(&h)); }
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
                for x in &mut v { (*x, idx) = (alpha[idx % alpha.len()], idx / alpha.len()); }
                let s = v.iter().position(|b| !matches!(b, b' ' | b'\t')).unwrap_or(len);
                let e = v[s..].iter().rposition(|b| !matches!(b, b' ' | b'\t')).map_or(s, |i| s + i + 1);
                assert_eq!(trim_ows(&v), &v[s..e]);
            }
        }
    }

    #[test] fn binary_http_vectorized_boundaries_and_host_short_circuit() {
        use binary_http::BinaryHttpError as BHE;
        let (cfg, lus) = (SecureConfig::default(), SecureConfig::default().with_strict_no_underscores(false));
        for len in 1..=40usize {
            let (name, val) = (vec![b'a'; len], vec![b'v'; len]);
            assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com"), (&name, &val)], &cfg).is_ok());
            for &ows in b" \t" {
                let (mut lead, mut trail) = (val.clone(), val.clone());
                (lead[0], trail[len - 1]) = (ows, ows);
                assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&name, &lead)], &cfg), Err(BHE::InvalidHeaderValue));
                assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&name, &trail)], &cfg), Err(BHE::InvalidHeaderValue));
            }
            let (mut up, mut us) = (name.clone(), name.clone());
            (up[len / 2], us[len - 1]) = (b'A', b'_');
            assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&up, b"1")], &cfg), Err(BHE::InvalidHeaderName));
            assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&us, b"1")], &cfg), Err(BHE::HeaderSecurity(UnderscoreInHeaderName)));
            assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&us, b"1")], &lus).is_ok());
            if len >= 3 {
                for &okb in &[b'\t', 0x80u8, 0xff] {
                    let mut mv = val.clone(); mv[len / 2] = okb;
                    assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (&name, &mv)], &cfg).is_ok());
                }
            }
        }
        assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-empty", b"")], &cfg).is_ok());
        assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"content_length", b"5")], &lus), Err(BHE::HeaderSecurity(UnderscoreInHeaderName)));
        for (auth, host, ok) in [
            (b"api.example.com:443".as_slice(), b"api.example.com:443".as_slice(), true),
            (b"api.example.com:443", b"API.EXAMPLE.COM:443", true),
            (b"[2001:db8::1]:8443", b"[2001:db8::1]:8443", true),
            (b"api.example.com", b"other.example.com", false),
        ] {
            assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", auth), (b"host", host)], &cfg).is_ok(), ok);
        }
        assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a23456789012345..com")], &cfg), Err(BHE::HeaderSecurity(MalformedHost)));
        let long_v = vec![b'z'; 40];
        assert!(vresp(&[(b":status", b"200"), (b"x-long-header-name-0123", &long_v)], &cfg).is_ok());
        assert!(vtrail(&[(b"x-trailer-name-01234567", &long_v)], &cfg).is_ok());
    }

    #[test] fn bytesink_headmeta_and_framing_pair_api() {
        let mut buf = [0xAAu8; 6];
        let mut s = SliceSink::new(&mut buf);
        assert!(s.is_empty() && s.remaining() == 6);
        s.push_byte(1).unwrap(); s.push_slice(&[2, 3]).unwrap(); s.try_extend_zeros(2).unwrap();
        th!(eq s.as_slice() => &[1, 2, 3, 0, 0]; s.try_extend_from_slice(&[9, 9]) => Err(SinkOverflow); s.as_slice() => &[1, 2, 3, 0, 0];);
        s.truncate(2);
        th!(eq s.into_written() => &[1, 2]; !format!("{}", SinkOverflow).is_empty() => true;);
        let hm = HeadMeta::new(HeadMeta::METHOD_CONNECT, true, 1);
        th!(all hm.is_known_method() && hm.is_connect() && hm.strict_crlf && hm.leading_empty_lines == 1; !HeadMeta::new(HeadMeta::METHOD_UNKNOWN, false, 0).is_known_method(););
        let cfg = SecureConfig::default();
        for (c, is_resp, st, pairs, exp) in [
            (cfg, false, None, &[(b"Content-Length".as_slice(), b"  42 \t".as_slice())][..], Ok((Some(42), false))),
            (cfg.with_allow_te_list(true), false, None, &[(b"Transfer-Encoding", b"gzip"), (b"Transfer-Encoding", b"chunked")], Ok((None, true))),
            (cfg, false, None, &[(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")], Err(ContentLengthAndTransferEncoding)),
            (cfg, false, None, &[(b"X_Bad", b"1")], Err(UnderscoreInHeaderName)),
            (cfg, true, Some(204), &[(b"Content-Length", b"5")], Err(UnexpectedBody)),
            (cfg, true, Some(304), &[(b"Content-Length", b"5")], Ok((Some(5), false))),
        ] {
            let mut fr = if is_resp { FramingState::new_response(&c) } else { FramingState::new(&c) };
            for &(n, v) in pairs { fr.header_pair(n, v, 1); }
            assert_eq!(fr.finish_framing(1, st), exp);
        }
        let (mut sbuf, mut tiny) = ([0u8; 256], [0u8; 2]);
        let (mut ss, mut ts) = (SliceSink::new(&mut sbuf), SliceSink::new(&mut tiny));
        binary_http::encode_string_prefixed(b"www.example.com", 7, 0x80, 0x00, true, &mut ss).unwrap();
        assert!((ss.as_slice()[0] & 0x80) != 0);
        assert_eq!(binary_http::encode_string_prefixed(b"www.example.com", 7, 0x80, 0x00, true, &mut ts), Err(SinkOverflow));
    }

    #[cfg(feature = "alloc")]
    #[test] fn shared_binary_http_codec_fieldblock_arena_and_index() {
        use binary_http::{
            decode_string_prefixed, encode_string_prefixed, fast_hash_pair, fast_hash_slice, DynamicArena, FieldBlock, IndexingMode, StringCodecError, TwoWayIndex,
        };
        assert_eq!(IndexingMode::default(), IndexingMode::Indexed);
        assert!(!format!("{}", StringCodecError::Incomplete).is_empty() && !format!("{}", StringCodecError::InvalidHuffman).is_empty());

        // Prefixed string round-trips (short <=128B Huffman, long >128B Huffman, raw)
        let long_s = b"https://example.com/api/v1/items/list?filter=active&sort=desc&cursor=0123456789abcdef".repeat(3);
        for input in [b"".as_slice(), b"a", b"www.example.com", long_s.as_slice()] {
            for use_huff in [false, true] {
                let mut enc = Vec::new();
                encode_string_prefixed(input, 7, 0x80, 0x00, use_huff, &mut enc).unwrap();
                let mut dec = Vec::new();
                assert_eq!(decode_string_prefixed(&enc, 7, 0x80, &mut dec, input.len() + 16), Ok(enc.len()));
                assert_eq!(dec, input);
            }
        }

        // FieldBlock inline, spillover (>512B and >24 headers), masks, decode_string_into
        let mut fb = FieldBlock::new();
        assert!(fb.is_empty());
        fb.push_with_flags(b":method", b"GET", false, true, false);
        fb.push_packed_pair(b"x-testval", 6, true, false, true);
        fb.push_lower_name(b"X-Mixed", b"Ok");
        fb.push_prefixed(b":path", b"/", b"index.html");
        assert_eq!(fb.len(), 4);
        assert_eq!(fb.get(0), Some((b":method".as_slice(), b"GET".as_slice())));
        assert_eq!(fb.get(1), Some((b"x-test".as_slice(), b"val".as_slice())));
        assert_eq!(fb.get(2), Some((b"x-mixed".as_slice(), b"Ok".as_slice())));
        assert_eq!(fb.get(3), Some((b":path".as_slice(), b"/index.html".as_slice())));
        assert_eq!(fb.static_masks(), (1 << 1, 1 << 0));
        assert!(!fb.is_never_indexed(0) && fb.is_never_indexed(1));
        let mut enc_s = Vec::new();
        encode_string_prefixed(b"www.example.com", 7, 0x80, 0x00, true, &mut enc_s).unwrap();
        let (sp_dec, used) = fb.decode_string_into::<7, 0x80>(&enc_s, 64).unwrap();
        assert_eq!((used, sp_dec.as_slice(fb.buffer())), (enc_s.len(), b"www.example.com".as_slice()));
        // Spill both inline headers (>24) and inline bytes (>512) and never_indexed (>=64)
        for i in 0..70usize {
            let v = vec![b'x'; 20];
            fb.push_with_flags(b"x-hdr", &v, false, false, i == 66);
        }
        assert!(fb.len() == 74 && fb.is_never_indexed(70) && !fb.is_never_indexed(69));
        fb.clear();
        assert!(fb.is_empty() && fb.buffer().is_empty() && fb.static_masks() == (0, 0));

        // DynamicArena: HPACK newest-first + QPACK absolute + ref_count + compaction + insert_from_self self-eviction safety
        let mut arena: DynamicArena<u32> = DynamicArena::new(96);
        let a0 = arena.insert(b"x-a", b"1111111111", 0, false).unwrap(); // 3+10+32 = 45
        let a1 = arena.insert(b"x-b", b"2222222222", 0, false).unwrap(); // 3+10+32 = 45 (total 90 <= 96)
        assert_eq!((a0, a1, arena.len(), arena.size()), (0, 1, 2, 90));
        assert_eq!(arena.get_newest(0), Some((b"x-b".as_slice(), b"2222222222".as_slice())));
        assert_eq!(arena.get_newest(1), Some((b"x-a".as_slice(), b"1111111111".as_slice())));
        *arena.meta_mut_absolute(a1).unwrap() = 3;
        assert_eq!(arena.get_absolute_meta(a1).unwrap().meta, 3);
        // Self-eviction test: rel_idx=1 refers to a0 (oldest); new entry size = 3+20+32 = 55 > 96-90, evicts a0 while copying a0's name!
        let a2 = arena.insert_from_self(1, Some(&[b'z'; 20]), 0).unwrap();
        assert_eq!(a2, 2);
        assert_eq!(arena.get_absolute(a0), None);
        assert_eq!(arena.get_absolute(a2), Some((b"x-a".as_slice(), [b'z'; 20].as_slice())));
        // Duplicate self when capacity forces full eviction of all prior entries (including source!)
        let a3 = arena.insert_from_self(0, Some(&[b'y'; 60]), 0).unwrap(); // 3+60+32 = 95 <= 96
        assert_eq!((a3, arena.len(), arena.get_absolute(a3)), (3, 1, Some((b"x-a".as_slice(), [b'y'; 60].as_slice()))));
        // Oversize insert with clear_on_oversize = true clears table (HPACK RFC 7541 §4.4)
        assert_eq!(arena.insert(b"big", &[b'q'; 100], 0, true), None);
        assert!(arena.is_empty());

        // TwoWayIndex
        let mut idx = TwoWayIndex::new(64);
        assert!(idx.is_empty());
        let h = fast_hash_pair(b"host", b"example.com") as usize;
        let hn = fast_hash_slice(b"host") as usize;
        assert_ne!(hn, 0);
        idx.insert(h, 1);
        idx.insert(h, 2);
        assert_eq!(idx.get(h), [2, 1]);
        idx.insert(h, 3);
        assert_eq!(idx.get(h), [3, 2]);
        idx.clear();
        assert_eq!(idx.get(h), [0, 0]);
    }

    #[test] fn wave_12b0_regressions_static_mask_101_host_and_huffman() {
        use binary_http::{validate_response, validate_trailers, BinaryHttpError as BHE};
        use marbhttp_header_secure::huffman::{huffman_decode_into_slice, huffman_encode_into, huffman_encode_into_slice, huffman_encode_shorter, huffman_encoded_len, HuffmanError};

        // 1. P1 static_name_mask MUST NEVER skip forbidden/hop-by-hop header checks or pseudo-header placement
        let (cfg, all_static) = (SecureConfig::default(), (u64::MAX, u64::MAX));
        for &(bad_name, bad_val) in &[
            (b"transfer-encoding".as_slice(), b"chunked".as_slice()), (b"connection", b"keep-alive"), (b"keep-alive", b"timeout=5"),
            (b"proxy-connection", b"keep-alive"), (b"upgrade", b"h2c"), (b"te", b"gzip"), (b"te", b"trailers, deflate"), (b"te", b""),
        ] {
            assert_eq!(vreq_static(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (bad_name, bad_val)], &cfg), Err(BHE::ForbiddenHeader));
            let (sb, sh) = mk_pairs(&[(b":status", b"200"), (bad_name, bad_val)]);
            assert_eq!(validate_response::<true>(&sh, &sb, all_static, &cfg), Err(BHE::ForbiddenHeader));
            let (tb, th) = mk_pairs(&[(bad_name, bad_val)]);
            assert_eq!(validate_trailers::<true>(&th, &tb, all_static, &cfg), Err(BHE::ForbiddenHeader));
        }
        assert!(vreq_static(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"te", b"trailers")], &cfg).is_ok());
        assert_eq!(vreq_static(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"x-a", b"1"), (b":authority", b"example.com")], &cfg), Err(BHE::InvalidPseudoHeader));
        assert_eq!(vreq_static(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"", b"v")], &cfg), Err(BHE::InvalidHeaderName));

        // 2. SecureResponseOutcome::should_keep_alive returns false for 101 Switching Protocols
        let r101_11 = b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
        let m101_11 = validate_response_headers(r101_11, &[hdr(34, 10, 46, 7), hdr(55, 7, 64, 9)], &cfg, 1, Some(101)).unwrap();
        let o101_11 = SecureResponseOutcome::_from_meta(r101_11.len(), 1, 101, sp(13, 19), 2, m101_11);
        assert!(!o101_11.should_keep_alive() && !o101_11.should_keep_alive_for_method(RequestMethod::Other) && o101_11.is_protocol_upgrade());
        let r101_10 = b"HTTP/1.0 101 Switching Protocols\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
        let m101_10 = validate_response_headers(r101_10, &[hdr(34, 10, 46, 19), hdr(67, 7, 76, 9)], &cfg, 0, Some(101)).unwrap();
        let o101_10 = SecureResponseOutcome::_from_meta(r101_10.len(), 0, 101, sp(13, 19), 2, m101_10);
        assert!(!o101_10.should_keep_alive());
        let r204 = b"HTTP/1.1 204 No Content\r\n\r\n";
        let m204 = validate_response_headers(r204, &[], &cfg, 1, Some(204)).unwrap();
        assert!(SecureResponseOutcome::_from_meta(r204.len(), 1, 204, sp(13, 10), 0, m204).should_keep_alive());

        // 3. 16-32B hostname validation edge cases (www.kittyhell.com, boundary consecutive dots, numeric TLD, trailing dot)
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
                // Leading digit in non-all-numeric TLD is accepted (falls back to slow path), all-numeric TLD rejected
                one[dot_pos + 1] = b'0';
                assert_eq!(host_valid(&one), dot_pos + 2 < sl);
                one[dot_pos + 1..].fill(b'0');
                assert!(!host_valid(&one));
            }
            for dup_pos in 0..sl - 1 {
                let mut dup = base.clone();
                dup[dup_pos] = b'.';
                dup[dup_pos + 1] = b'.';
                assert!(!host_valid(&dup));
            }
        }
        // Specific 32B boundary consecutive dots across word/chunk seams: (7,8), (15,16), (23,24)
        for pos in [7usize, 15, 23] {
            let mut h = [b'a'; 32];
            h[pos] = b'.';
            h[pos + 1] = b'.';
            assert!(!host_valid(&h));
        }

        // 4. Huffman 33-96B (and >96B) encode/decode round-trips with u64 encoder + 96B stack decode path
        let pattern = b"https://www.kittyhell.com/api/v2/headers?cache=no-store&accept=application/json&token=0123456789abcdef";
        for len in [0usize, 1, 17, 32, 33, 48, 60, 63, 64, 65, 80, 95, 96, 97, pattern.len()] {
            let src = &pattern[..len];
            let mut sbuf = [0u8; 256];
            let mut sink = SliceSink::new(&mut sbuf);
            huffman_encode_into(src, &mut sink).unwrap();
            let enc = sink.as_slice();
            assert_eq!(enc.len(), huffman_encoded_len(src));
            let mut slice_enc = [0u8; 256];
            assert_eq!(huffman_encode_into_slice(src, &mut slice_enc[..enc.len()]), Some(enc.len()));
            assert_eq!(&slice_enc[..enc.len()], enc);
            if !enc.is_empty() {
                assert_eq!(huffman_encode_into_slice(src, &mut slice_enc[..enc.len() - 1]), None);
            }
            let mut dec_buf = [0u8; 256];
            let n = huffman_decode_into_slice(enc, &mut dec_buf).unwrap();
            assert_eq!(&dec_buf[..n], src);
            // Overflow check on SliceSink
            if !enc.is_empty() {
                let mut small = [0u8; 256];
                let mut small_sink = SliceSink::new(&mut small[..enc.len() - 1]);
                assert_eq!(huffman_encode_into(src, &mut small_sink), Err(SinkOverflow));
            }
            // huffman_encode_shorter
            let mut shorter_buf = [0u8; 256];
            let mut shorter_sink = SliceSink::new(&mut shorter_buf);
            let res = huffman_encode_shorter(src, &mut shorter_sink);
            if enc.len() < src.len() {
                assert_eq!(res, Some(enc.len()));
                assert_eq!(shorter_sink.as_slice(), enc);
            } else {
                assert_eq!(res, None);
                assert!(shorter_sink.is_empty());
            }
            #[cfg(feature = "alloc")]
            {
                use marbhttp_header_secure::huffman::{huffman_decode, huffman_encode};
                let mut vec_enc = Vec::new();
                huffman_encode(src, &mut vec_enc);
                assert_eq!(vec_enc, enc);
                let mut vec_dec = Vec::new();
                huffman_decode(enc, &mut vec_dec, len).unwrap();
                assert_eq!(vec_dec, src);
                if len > 0 {
                    let mut tight = Vec::new();
                    assert_eq!(huffman_decode(enc, &mut tight, len - 1), Err(HuffmanError::OutputTooLarge));
                    assert!(tight.is_empty());
                }
            }
        }
        // 30-bit Huffman symbols (\n, \r, 0x16) stress-test u64 accumulator max shift (31 + 30 = 61 < 64)
        let heavy_30bit = [b'\n', b'\r', 0x16, b'a', b'\n', b'\r', 0x16, 0x00, 0xff, b'\n', b'\r', 0x16];
        let mut hbuf = [0u8; 128];
        let mut hsink = SliceSink::new(&mut hbuf);
        huffman_encode_into(&heavy_30bit, &mut hsink).unwrap();
        assert_eq!(hsink.len(), huffman_encoded_len(&heavy_30bit));
        let mut hdec = [0u8; 64];
        let hn = huffman_decode_into_slice(hsink.as_slice(), &mut hdec).unwrap();
        assert_eq!(&hdec[..hn], &heavy_30bit);
        // Invalid EOS padding rejected by shared BitReader::verify_eos_padding
        assert_eq!(huffman_decode_into_slice(&[0x00], &mut hdec), Err(HuffmanError::InvalidCode));
    }

    #[test] fn security_hardening_and_outbound_encoder_suite() {
        use binary_http::{http1_target_to_path, validate_request, write_http1_request, write_http1_response, BinaryHttpError as BHE};

        // 1. https:// target translation strips scheme cleanly
        assert_eq!(http1_target_to_path(b"https://a.com/p?q=1"), (b"".as_slice(), b"/p?q=1".as_slice()));
        assert_eq!(http1_target_to_path(b"HTTPS://a.com?q=1"), (b"/".as_slice(), b"?q=1".as_slice()));
        assert_eq!(http1_target_to_path(b"https://a.com"), (b"/".as_slice(), b"".as_slice()));

        // 2. Mandatory authority/Host enforcement when enabled
        let strict_auth = SecureConfig::default().with_require_authority_or_host(true);
        assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/")], &strict_auth), Err(BHE::HeaderSecurity(MissingHost)));
        assert_eq!(vreq(&[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/")], &strict_auth), Err(BHE::HeaderSecurity(MissingHost)));
        assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b"host", b"example.com")], &strict_auth).is_ok());
        assert!(vreq(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com")], &strict_auth).is_ok());

        // 3. prefixed_int::encode_into edge & atomicity checks
        let mut tiny_pi = [0u8; 1];
        let mut s_pi = SliceSink::new(&mut tiny_pi);
        th!(eq prefixed_int::encode_into(1337, 5, 0, &mut s_pi) => Err(SinkOverflow); s_pi.is_empty() => true; prefixed_int::encode_into(1, 0, 0, &mut s_pi) => Err(SinkOverflow); prefixed_int::encode_into(1, 9, 0, &mut s_pi) => Err(SinkOverflow); prefixed_int::encoded_len(1, 0) => 0; prefixed_int::encoded_len(1, 9) => 0;);

        // 4. ByteSink::try_claim_slice object safety & write_http1_request/response (single + multi-cookie + overflow)
        let mut claim_arr = [0u8; 16];
        let mut claim_sink = SliceSink::new(&mut claim_arr);
        let dyn_sink: &mut dyn ByteSink = &mut claim_sink;
        dyn_sink.try_claim_slice(4).unwrap().copy_from_slice(b"test");
        assert!(dyn_sink.len() == 4 && dyn_sink.try_claim_slice(20).is_none());
        let (cb, ch) = mk_pairs(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.com"), (b":path", b"/"), (b"cookie", b"a=1"), (b"x-k", b"v"), (b"cookie", b"b=2")]);
        let head = validate_request::<false, true>(&ch, &cb, (0, 0), &strict_auth).unwrap();
        let (r_mc, w_mc) = with_sink::<128, _>(|s| write_http1_request(head.method, head.authority, head.path, head.host, &ch[head.regular_start..], &cb, s));
        assert_eq!((r_mc, w_mc.as_slice()), (Ok(()), b"GET / HTTP/1.1\r\nhost: a.com\r\nx-k: v\r\ncookie: a=1; b=2\r\n\r\n".as_slice()));
        let (r_sh, w_sh) = with_sink::<10, _>(|s| write_http1_request(head.method, head.authority, head.path, head.host, &ch[head.regular_start..], &cb, s));
        assert_eq!((r_sh, w_sh.is_empty()), (Err(BHE::BufferTooSmall), true));
        let (r_rp, w_rp) = with_sink::<128, _>(|s| write_http1_response(200, &ch[head.regular_start..], &cb, s));
        assert_eq!((r_rp, w_rp.as_slice()), (Ok(()), b"HTTP/1.1 200 \r\nx-k: v\r\ncookie: a=1; b=2\r\n\r\n".as_slice()));

        // 5. Outbound HTTP/1.1 head encoders & canonical_reason
        let cfg = SecureConfig::default();
        assert_eq!((canonical_reason(200), canonical_reason(404), canonical_reason(503), canonical_reason(599)), ("OK", "Not Found", "Service Unavailable", ""));
        let mut req_arr = [0u8; 256];
        let mut req_buf = SliceSink::new(&mut req_arr);
        let n = encode_http1_request_head(b"GET", b"/v1/items?a=1", &[(b"Host", b"api.example.com"), (b"Accept", b"application/json")], &cfg, &mut req_buf).unwrap();
        assert_eq!((n, req_buf.as_slice()), (req_buf.len(), b"GET /v1/items?a=1 HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\n\r\n".as_slice()));
        assert_eq!(encode_http1_request_head(b"GET", b"/", &[(b"Host", b"a.com"), (b"X-Inj", b"1\r\nEvil: 2")], &cfg, &mut req_buf), Err(Http1EncodeError::Security(MalformedHeaderValue)));
        assert_eq!(encode_http1_request_head(b"GET", b"/", &[(b"Accept", b"*/*")], &cfg, &mut req_buf), Err(Http1EncodeError::Security(MissingHost)));
        let mut resp_buf = [0u8; 128];
        let mut resp_sink = SliceSink::new(&mut resp_buf);
        let rn = encode_http1_response_head(201, &[(b"Content-Length", b"5"), (b"Content-Type", b"text/plain")], &cfg, &mut resp_sink).unwrap();
        assert_eq!((rn, resp_sink.as_slice()), (resp_sink.len(), b"HTTP/1.1 201 Created\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\n".as_slice()));
        assert_eq!(encode_http1_response_head(204, &[(b"Content-Length", b"5")], &cfg, &mut resp_sink), Err(Http1EncodeError::Security(UnexpectedBody)));
        assert_eq!(encode_http1_response_head(99, &[], &cfg, &mut resp_sink), Err(Http1EncodeError::Security(Parse(ParseError::Invalid))));
        assert!(!format!("{}", Http1EncodeError::BufferTooSmall).is_empty() && core::error::Error::source(&Http1EncodeError::Security(MissingHost)).is_some());

        // 6. Huffman >512B single-pass shorter + heap pre-allocation DoS cap
        #[cfg(feature = "alloc")]
        {
            use binary_http::{FieldBlock, StringCodecError};
            let big_ascii = b"https://api.example.com/v1/resources/items?page=1&limit=100&sort=desc&token=abcdef0123456789".repeat(8);
            let mut enc_big = Vec::new();
            let hlen = huffman::huffman_encode_shorter(&big_ascii, &mut enc_big).unwrap();
            assert_eq!(hlen, enc_big.len());
            let mut dec_big = Vec::new();
            huffman::huffman_decode(&enc_big, &mut dec_big, big_ascii.len()).unwrap();
            assert_eq!(dec_big, big_ascii);

            // Huge Huffman string with small max_add must fail with TooLarge without huge allocation
            let mut dos_wire = Vec::new();
            prefixed_int::encode(4096, 7, 0x80, &mut dos_wire);
            dos_wire.extend(core::iter::repeat_n(0x00u8, 4096));
            let mut fb = FieldBlock::new();
            assert_eq!(fb.decode_string_into::<7, 0x80>(&dos_wire, 64), Err(StringCodecError::TooLarge));
        }
    }
    #[test] fn wave_13b_shared_helpers_and_huffman_checked() {
        use binary_http::{expected_response_body_len, verify_http1_request_head, write_atomic, ExtensiblePriority, RequestMethod};
        for (raw, exp) in [
            (b"".as_slice(), Some(ExtensiblePriority::default())),
            (b"u=0, i", Some(ExtensiblePriority { urgency: 0, incremental: true })),
            (b"u=7;foo=bar, i=?0;baz", Some(ExtensiblePriority { urgency: 7, incremental: false })),
            (b"u=1, i=?1", Some(ExtensiblePriority { urgency: 1, incremental: true })),
            (b"u=9, unknown=1", Some(ExtensiblePriority::default())),
            (b"u=1\r\n", None), (b"u=1\x00", None), (b"u=1\x1f", None), (b"u=1\x7f", None), (b"\ni", None),
        ] { assert_eq!(ExtensiblePriority::parse(raw), exp); }
        let (mut sbuf, mut tiny) = ([0u8; 8], [0u8; 2]);
        let mut sink = SliceSink::new(&mut sbuf);
        th!(eq ExtensiblePriority { urgency: 1, incremental: true }.encode(&mut sink) => Ok(6); sink.as_slice() => b"u=1, i"; ExtensiblePriority { urgency: 1, incremental: false }.encode(&mut SliceSink::new(&mut tiny)) => Err(SinkOverflow););
        for (st, cl, m, exp) in [
            (200, Some(42), RequestMethod::Head, Some(0)), (100, None, RequestMethod::Other, Some(0)), (204, None, RequestMethod::Other, Some(0)),
            (304, Some(10), RequestMethod::Other, Some(0)), (200, Some(10), RequestMethod::Connect, None), (403, Some(10), RequestMethod::Connect, Some(10)),
            (200, Some(128), RequestMethod::Other, Some(128)), (200, None, RequestMethod::Other, None),
        ] { assert_eq!(expected_response_body_len(st, cl, m), exp); }
        let mut abuf = [0u8; 8];
        let mut asink = SliceSink::new(&mut abuf);
        asink.try_extend_from_slice(b"OK").unwrap();
        let res: Result<usize, SinkOverflow> = write_atomic(&mut asink, |s| { s.try_extend_from_slice(b"1234")?; s.try_extend_from_slice(b"56789")?; Ok(()) });
        th!(eq res => Err(SinkOverflow); asink.as_slice() => b"OK"; write_atomic::<_, SinkOverflow, _>(&mut asink, |s| s.try_extend_from_slice(b"!!")) => Ok(2); asink.as_slice() => b"OK!!";);
        let cfg = SecureConfig::new();
        for (raw, ok) in [
            (b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(), true),
            (b"GET /bad HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", false),
            (b"GET /smug HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false),
            (b"GET /ctl HTTP/1.1\r\nHost: a\r\nX-Test: a\x00b\r\n\r\n", false),
        ] { assert_eq!(verify_http1_request_head(raw, &cfg).is_ok(), ok); }
        for &(plain, exp_val, exp_name) in &[
            (b"".as_slice(), true, false), (b"a", true, true), (b"content-type", true, true), (b"x-custom-header-0123456789", true, true),
            (b"X-Upper", true, false), (b"x_under", true, false), (b":path", true, false), (b"application/json; charset=utf-8", true, false),
            (b" leading-space", false, false), (b"trailing-space ", false, false), (b"slow-tilde~here", false, false),
        ] {
            let (mut enc_buf, mut dec) = ([0u8; 128], [0u8; 128]);
            let mut enc_sink = SliceSink::new(&mut enc_buf);
            huffman::huffman_encode_into(plain, &mut enc_sink).unwrap();
            let (n, flags) = huffman::huffman_decode_into_slice_checked(enc_sink.as_slice(), &mut dec).unwrap();
            assert_eq!((&dec[..n], (flags & 1) != 0, (flags & 2) != 0), (plain, exp_val, exp_name));
        }
        th!(eq huffman::huffman_decode_into_slice_checked(&[0xFF, 0xFF, 0xFF, 0xFF], &mut [0u8; 8]) => Err(huffman::HuffmanError::InvalidCode); huffman::huffman_decode_into_slice_checked(&[0x00], &mut [0u8; 0]) => Err(huffman::HuffmanError::OutputTooLarge););
    }

    #[test] fn fused_huffman_flags_swar_pchar_priority_and_padded_arena() {
        use marbhttp_header_secure::binary_http::{
            huffman::{
                self, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR,
            },
            path_valid, validate_request, BinaryHttpError, ValidationProvenance,
        };
        use marbhttp_header_secure::{SecureConfig, SecureError, SliceSink};

        // 1. Fused Huffman character-class flags
        let flag_cases: &[(&[u8], u8)] = &[
            (b"content-type", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_NAME | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_LOWER_TCHAR),
            (b"x_under", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_HAS_UNDERSCORE | HUFF_FLAG_LOWER_TCHAR),
            (b"X-Upper", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR),
            (b"a b", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_HAS_OWS),
            (b" lead", HUFF_FLAG_HAS_OWS),
            (b"trail ", HUFF_FLAG_HAS_OWS),
            (b"a\tb", HUFF_FLAG_HAS_OWS),
            (b"/v1/orders?limit=50&currency=USD", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR),
            (b"/v1/%20ok", HUFF_FLAG_CLEAN_VALUE),
            // '[' and ']' are 13-bit slow Huffman codes; slow symbols conservatively clear fast flags
            (b"/v1/[a]", 0),
            (b"a~b", 0),
            (b"a\x01b", 0),
        ];
        for &(plain, exp_flags) in flag_cases {
            let mut enc_buf = [0u8; 128];
            let mut enc_sink = SliceSink::new(&mut enc_buf);
            huffman::huffman_encode_into(plain, &mut enc_sink).unwrap();
            let mut dec = [0u8; 128];
            let (n, flags) = huffman::huffman_decode_into_slice_checked(enc_sink.as_slice(), &mut dec).unwrap();
            assert_eq!(&dec[..n], plain);
            assert_eq!(flags, exp_flags, "fused flags mismatch for {plain:?}");
        }

        // 2. <16-byte pchar_valid SWAR and short-path edge cases (lengths 1..=15)
        let cfg = SecureConfig::new();
        let cfg_br = SecureConfig::new().with_allow_browser_target(true);
        for len in 1..=15usize {
            let mut p = [b'a'; 16];
            p[0] = b'/';
            assert!(path_valid(&p[..len], b"GET", &cfg).is_ok(), "len={len}");
            if len >= 2 {
                p[len - 1] = b'\x01';
                assert_eq!(path_valid(&p[..len], b"GET", &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)));
                p[len - 1] = b' ';
                assert_eq!(path_valid(&p[..len], b"GET", &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)));
                p[len - 1] = b'[';
                assert_eq!(path_valid(&p[..len], b"GET", &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)));
                assert!(path_valid(&p[..len], b"GET", &cfg_br).is_ok(), "browser len={len}");
            }
        }
        assert!(path_valid(b"/v1/items?x=1&y=2", b"GET", &cfg).is_ok());
        assert!(path_valid(b"/a%2Fb", b"GET", &cfg).is_ok());
        assert_eq!(path_valid(b"/a%2", b"GET", &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)));
        assert_eq!(path_valid(b"/a%ZZb", b"GET", &cfg), Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)));

        // 3. BinaryRequestHead::priority capture (absent, single, duplicate first-wins, invalid value)
        let build_req = |extra: &[(&[u8], &[u8])]| {
            let mut all: Vec<(&[u8], &[u8])> = vec![(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/p")];
            all.extend_from_slice(extra);
            mk_pairs(&all)
        };
        let (b0, h0) = build_req(&[]);
        assert_eq!(validate_request::<true, false>(&h0, &b0, ValidationProvenance::default(), &cfg).unwrap().priority, None);
        let (b1, h1) = build_req(&[(b"priority", b"u=1, i")]);
        let r1 = validate_request::<true, false>(&h1, &b1, ValidationProvenance::default(), &cfg).unwrap();
        assert_eq!(r1.priority.map(|s| s.as_slice(&b1)), Some(b"u=1, i".as_slice()));
        let (b2, h2) = build_req(&[(b"priority", b"u=2"), (b"priority", b"u=5")]);
        let r2 = validate_request::<true, false>(&h2, &b2, ValidationProvenance::default(), &cfg).unwrap();
        assert_eq!(r2.priority.map(|s| s.as_slice(&b2)), Some(b"u=2".as_slice()));
        let (b3, h3) = build_req(&[(b"priority", b"u=2\x00")]);
        assert_eq!(validate_request::<true, false>(&h3, &b3, ValidationProvenance::default(), &cfg), Err(BinaryHttpError::InvalidHeaderValue));

        // 4. DynamicArena 32-byte padded_buffer across compaction boundaries + FieldBlock::push_packed_pair_padded
        #[cfg(feature = "alloc")]
        {
            use marbhttp_header_secure::binary_http::{DynamicArena, FieldBlock, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_VALUE};
            let mut arena: DynamicArena<u32> = DynamicArena::new(256);
            for i in 0..40u32 {
                let name = format!("x-hdr-{i:02}");
                let val = format!("val-{i:02}-payload");
                arena.insert(name.as_bytes(), val.as_bytes(), i, true);
                assert!(arena.padded_buffer().len() >= arena.buffer().len() + FIELD_BLOCK_INLINE_PAD);
            }
            let mut fb = FieldBlock::new();
            for rel in 0..arena.len() {
                let e = arena.get_newest_meta(rel).unwrap();
                let total = (e.name_len + e.val_len) as usize;
                fb.push_packed_pair_padded(arena.padded_buffer(), e.off as usize, total, e.name_len as usize, PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
                let (exp_n, exp_v) = arena.get_newest(rel).unwrap();
                assert_eq!(fb.get(rel), Some((exp_n, exp_v)));
            }
            assert_eq!(fb.len(), arena.len());
        }

        // 5. Single-pass outbound HTTP/1.1 header validation edge cases
        let mut out = [0u8; 512];
        assert_eq!(
            encode_http1_request_head(b"GET", b"/", &[(b"Host", b"a.example"), (b"Host", b"b.example")], &cfg, &mut SliceSink::new(&mut out)),
            Err(Http1EncodeError::Security(SecureError::DuplicateHost))
        );
        assert_eq!(
            encode_http1_request_head(b"GET", b"/", &[(b"Host", b"a.example"), (b"x_under", b"1")], &cfg, &mut SliceSink::new(&mut out)),
            Err(Http1EncodeError::Security(SecureError::UnderscoreInHeaderName))
        );
        assert!(encode_http1_request_head(b"GET", b"/", &[(b"Host", b"a.example"), (b"x_under", b"1")], &cfg.with_strict_no_underscores(false), &mut SliceSink::new(&mut out)).is_ok());
        assert_eq!(
            encode_http1_response_head(200, &[(b"Content-Length", b"5"), (b"Transfer-Encoding", b"chunked")], &cfg, &mut SliceSink::new(&mut out)),
            Err(Http1EncodeError::Security(SecureError::ContentLengthAndTransferEncoding))
        );

        // 6. Wave 2 RFC edge cases: ExtensiblePriority quoted-string commas, write_http1_response status range,
        //    verify_http1_request_head SWAR, and headers_no_underscores with Connection/Content-Length.
        use marbhttp_header_secure::binary_http::{verify_http1_request_head, write_http1_response, ExtensiblePriority};
        assert_eq!(ExtensiblePriority::parse(b"x=\"a,u=0,i\""), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse(b"x=\"a\\\",u=0,i\", u=1"), Some(ExtensiblePriority { urgency: 1, incremental: false }));
        assert_eq!(ExtensiblePriority::parse(b"x=\"unclosed,u=0"), None);
        assert_eq!(ExtensiblePriority::parse(b"x=\"dangling\\"), None);
        for bad_status in [0u16, 99, 600, 999, 1000, u16::MAX] {
            assert_eq!(write_http1_response(bad_status, &[], &[], &mut SliceSink::new(&mut out)), Err(BinaryHttpError::InvalidPseudoHeader));
        }
        let ok_req = b"GET /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\nX-Custom-1: alpha\r\nX-Custom-2: beta\r\n\r\n";
        let verified = verify_http1_request_head(ok_req, &cfg).unwrap();
        assert_eq!((verified.header_count, verified.content_length, verified.should_keep_alive()), (5, Some(42), true));
        assert_eq!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Bad: a\x01b\r\n\r\n", &cfg), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Bare: a\n\r\n", &cfg), Err(SecureError::BareLineEnding));
        assert_eq!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nNoColon\r\n\r\n", &cfg), Err(SecureError::MalformedHeaderName));
        assert!(verify_http1_request_head(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Obs: caf\xc3\xa9\r\n\r\n", &cfg).is_ok());
        // Short 4..7B SWAR name/value validation
        let (b4, h4) = build_req(&[(b"etag", b"abcd"), (b"x-id", b"1234567")]);
        assert!(validate_request::<false, true>(&h4, &b4, ValidationProvenance::default(), &cfg).is_ok());
        let (b4_bad, h4_bad) = build_req(&[(b"ETag", b"abcd")]);
        assert_eq!(validate_request::<false, true>(&h4_bad, &b4_bad, ValidationProvenance::default(), &cfg), Err(BinaryHttpError::InvalidHeaderName));
    }

    #[test] fn uri_target_authority_and_query_suite() {
        use marbhttp_header_secure::uri::{parse_authority, parse_authority_bytes, parse_path_and_query, parse_target, parse_target_bytes, parse_target_with_browser, HostKind, QueryIter, TargetForm};

        // Struct layout invariants
        assert_eq!(core::mem::size_of::<Header>(), 16);
        assert!(core::mem::size_of::<HeaderIndex>() <= 96);

        // 1. Origin-form targets
        let t1_buf = b"/items/42?sort=asc&limit=10";
        let t1 = parse_target_bytes(t1_buf).unwrap();
        assert_eq!((t1.form(), t1.scheme_slice(t1_buf), t1.authority(), t1.host_slice(t1_buf), t1.port()), (TargetForm::Origin, None, None, None, None));
        assert_eq!((t1.path_slice(t1_buf), t1.query_slice(t1_buf)), (Some(b"/items/42".as_slice()), Some(b"sort=asc&limit=10".as_slice())));
        let pairs: Vec<_> = t1.query_pairs(t1_buf).collect();
        assert_eq!(pairs, vec![(b"sort".as_slice(), b"asc".as_slice()), (b"limit", b"10")]);

        let t_root = parse_target_bytes(b"/").unwrap();
        assert_eq!((t_root.form(), t_root.path_slice(b"/"), t_root.query_slice(b"/")), (TargetForm::Origin, Some(b"/".as_slice()), None));
        assert_eq!(t_root.query_pairs(b"/").next(), None);

        let t_empty_q = parse_target_bytes(b"/empty?").unwrap();
        assert_eq!((t_empty_q.path_slice(b"/empty?"), t_empty_q.query_slice(b"/empty?")), (Some(b"/empty".as_slice()), Some(b"".as_slice())));
        assert_eq!(t_empty_q.query_pairs(b"/empty?").next(), None);

        // Browser target leniency
        let br_buf = b"/search?q=a[0]";
        assert_eq!(parse_target_bytes(br_buf), Err(MalformedRequestTarget));
        let t_br = parse_target_with_browser(br_buf, sp(0, br_buf.len() as u32), true).unwrap();
        assert_eq!((t_br.form(), t_br.path_slice(br_buf), t_br.query_slice(br_buf)), (TargetForm::Origin, Some(b"/search".as_slice()), Some(b"q=a[0]".as_slice())));

        // 2. Absolute-form targets
        let abs1 = b"https://api.example.com:8443/v1/users?active=true";
        let ta1 = parse_target_bytes(abs1).unwrap();
        assert_eq!((ta1.form(), ta1.scheme_slice(abs1), ta1.host_slice(abs1), ta1.port()), (TargetForm::Absolute, Some(b"https".as_slice()), Some(b"api.example.com".as_slice()), Some(8443)));
        assert_eq!(ta1.authority().unwrap().kind(), HostKind::RegName);
        assert_eq!((ta1.path_slice(abs1), ta1.query_slice(abs1)), (Some(b"/v1/users".as_slice()), Some(b"active=true".as_slice())));

        let abs_v6 = b"HTTP://[2001:db8::1]:8080/ws?k=v";
        let ta_v6 = parse_target_bytes(abs_v6).unwrap();
        let a_v6 = ta_v6.authority().unwrap();
        assert_eq!((ta_v6.form(), ta_v6.scheme_slice(abs_v6), a_v6.kind(), a_v6.host_slice(abs_v6), a_v6.host_unbracketed(abs_v6), a_v6.port()), (TargetForm::Absolute, Some(b"HTTP".as_slice()), HostKind::Ipv6, b"[2001:db8::1]".as_slice(), b"2001:db8::1".as_slice(), Some(8080)));
        assert_eq!((ta_v6.path_slice(abs_v6), ta_v6.query_slice(abs_v6)), (Some(b"/ws".as_slice()), Some(b"k=v".as_slice())));

        let abs_no_path = b"http://127.0.0.1";
        let ta_np = parse_target_bytes(abs_no_path).unwrap();
        assert_eq!((ta_np.form(), ta_np.authority().unwrap().kind(), ta_np.host_slice(abs_no_path), ta_np.port(), ta_np.path_and_query()), (TargetForm::Absolute, HostKind::Ipv4, Some(b"127.0.0.1".as_slice()), None, None));

        let abs_q_only = b"http://example.com?x=1";
        let ta_qo = parse_target_bytes(abs_q_only).unwrap();
        assert_eq!((ta_qo.path_slice(abs_q_only), ta_qo.query_slice(abs_q_only)), (Some(b"".as_slice()), Some(b"x=1".as_slice())));

        let abs_empty_port = b"http://example.com:/x";
        let ta_ep = parse_target_bytes(abs_empty_port).unwrap();
        assert_eq!((ta_ep.host_slice(abs_empty_port), ta_ep.port(), ta_ep.path_slice(abs_empty_port)), (Some(b"example.com".as_slice()), None, Some(b"/x".as_slice())));

        // 3. Authority-form targets (CONNECT)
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

        // 4. Asterisk-form target (OPTIONS *)
        let t_ast = parse_target_bytes(b"*").unwrap();
        assert_eq!((t_ast.form(), t_ast.scheme_slice(b"*"), t_ast.authority(), t_ast.path_and_query()), (TargetForm::Asterisk, None, None, None));

        // 5. Malformed targets & OOB spans
        for bad in [b"".as_slice(), b"//evil.com/x", b"/a#frag", b"/a%zz", b"http:///x", b"http://0177.0.0.1/", b"1bad://a.com/", b"example.com", b"example.com:", b"example.com:65536", b"example.com:443/p", b"example.com:443?q=1"] {
            assert_eq!(parse_target_bytes(bad), Err(MalformedRequestTarget), "expected error for {:?}", core::str::from_utf8(bad));
        }
        assert_eq!(parse_target(b"GET /", sp(99, 1)), Err(Parse(ParseError::Invalid)));
        assert_eq!(parse_authority(b"Host", sp(99, 1)), Err(Parse(ParseError::Invalid)));
        assert_eq!(parse_path_and_query(b"/a?b=1", sp(0, 6)).unwrap().query_slice(b"/a?b=1"), Some(b"b=1".as_slice()));
        assert_eq!(parse_path_and_query(b"", sp(0, 0)), Err(MalformedRequestTarget));
        assert_eq!(parse_path_and_query(b"/a#b", sp(0, 4)), Err(MalformedRequestTarget));

        // 6. Authority parity with host_valid across all security test vectors
        let ok_h = b"a a.b api.io localhost example.com dead.beef sub-1.Example.COM 123.example.com example.123.com a. example.com. example.com.:80 example.com.: a.com: example.com:0 example.com:65535 0.0.0.0 0.0.0.0:0 1.2.3.4:8080 10.0.0.1:00080 127.0.0.1 127.0.0.1: [::] [::1] [::1]: [::1]:443 [2001:db8::1] [::ffff:192.0.2.1]:443 foo_bar.example.com foo%20bar.example.com foo%2Fbar.com:8080";
        let bad_h = b". .. .example.com example..com : :80 example.com:65536 example.com:000080 example.com:abc 0 0177.0.0.1 127.0.0.1. 127.0.0.256 0x7f.0.0.1 127.1 [ ] [] [::1]x [::1]:65536 [::1%eth0] [1::2::3] example.com/path user@example.com foo%00.com";
        for h in toks(ok_h) {
            assert!(host_valid(h));
            let a = parse_authority_bytes(h).unwrap();
            assert!(!a.host_slice(h).is_empty());
        }
        for h in toks(bad_h) {
            assert!(!host_valid(h));
            assert_eq!(parse_authority_bytes(h), Err(MalformedHost));
        }
        // Specific authority edge cases: trailing dot + empty port vs explicit port
        let td_empty = parse_authority_bytes(b"example.com.:").unwrap();
        assert_eq!((td_empty.host_slice(b"example.com.:"), td_empty.port(), td_empty.kind()), (b"example.com.".as_slice(), None, HostKind::RegName));
        let td_port = parse_authority_bytes(b"example.com.:80").unwrap();
        assert_eq!((td_port.host_slice(b"example.com.:80"), td_port.port(), td_port.kind()), (b"example.com.".as_slice(), Some(80), HostKind::RegName));
        let v4_empty = parse_authority_bytes(b"127.0.0.1:").unwrap();
        assert_eq!((v4_empty.host_slice(b"127.0.0.1:"), v4_empty.port(), v4_empty.kind()), (b"127.0.0.1".as_slice(), None, HostKind::Ipv4));
        let v6_empty = parse_authority_bytes(b"[::1]:").unwrap();
        assert_eq!((v6_empty.host_slice(b"[::1]:"), v6_empty.host_unbracketed(b"[::1]:"), v6_empty.port(), v6_empty.kind()), (b"[::1]".as_slice(), b"::1".as_slice(), None, HostKind::Ipv6));

        // 7. QueryIter edge cases
        for (raw, exp) in [
            (b"".as_slice(), &[][..]), (b"&", &[]), (b"&&&", &[]), (b"flag", &[(b"flag".as_slice(), b"".as_slice())]),
            (b"a=", &[(b"a", b"")]), (b"=val", &[(b"", b"val")]), (b"=", &[(b"", b"")]), (b"a=b=c", &[(b"a", b"b=c")]),
            (b"&a=1&&flag&b=&=v&", &[(b"a", b"1"), (b"flag", b""), (b"b", b""), (b"", b"v")]),
        ] { assert_eq!(QueryIter::new(raw).collect::<Vec<_>>(), exp); }
        let mut qi = QueryIter::new(b"x=1");
        th!(eq qi.next() => Some((b"x".as_slice(), b"1".as_slice())); qi.next() => None; qi.next() => None;);

        // 8. Convenience methods on SecureMetadata and SecureOutcome
        let raw = b"GET /api/v1?x=1 HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n";
        let cfg = SecureConfig::default();
        let meta = req(raw, &cfg, 1, false).unwrap();
        let ah = meta.parse_host(raw).unwrap().unwrap();
        assert_eq!((ah.host_slice(raw), ah.port(), ah.kind()), (b"api.example.com".as_slice(), Some(8443), HostKind::RegName));
        let (ms, ps) = rline(raw);
        let outcome = SecureOutcome::_from_meta(raw.len(), ms, ps, 1, 1, meta);
        let ot = outcome.parse_target(raw).unwrap();
        assert_eq!((ot.form(), ot.path_slice(raw), ot.query_slice(raw)), (TargetForm::Origin, Some(b"/api/v1".as_slice()), Some(b"x=1".as_slice())));
        assert_eq!(outcome.parse_host(raw).unwrap().unwrap(), ah);
    }

    #[test] fn known_header_classifier_and_index_suite() {
        assert_eq!(KnownHeader::COUNT, 64);
        assert_eq!(KnownHeader::ALL.len(), 64);

        // 1. Round-trip every KnownHeader in lowercase, uppercase, and mixed case + mutation resistance
        let mut seen = [false; KnownHeader::COUNT];
        for &kh in &KnownHeader::ALL {
            let idx = kh.index();
            assert!(!seen[idx]);
            seen[idx] = true;
            let lower = kh.as_bytes();
            let upper: Vec<u8> = lower.iter().map(u8::to_ascii_uppercase).collect();
            let mixed: Vec<u8> = lower.iter().enumerate().map(|(i, &b)| if i % 2 == 0 { b.to_ascii_uppercase() } else { b }).collect();
            assert_eq!(classify_known_header(lower), Some(kh));
            assert_eq!(classify_known_header(&upper), Some(kh));
            assert_eq!(classify_known_header(&mixed), Some(kh));

            // Single-byte mutation at every position must NOT match
            for pos in 0..lower.len() {
                let mut mutated = lower.to_vec();
                mutated[pos] = if lower[pos] == b'-' { b'\r' } else if lower[pos] == b'2' { 0x12 } else if lower[pos] == b'z' { b'y' } else { b'z' };
                assert_ne!(classify_known_header(&mutated), Some(kh), "false positive on {:?}", mutated);
            }
        }
        assert!(seen.iter().all(|&x| x));

        // 2. Non-matching names across lengths and bit-5 collision candidates
        for bad in [
            b"".as_slice(), b"x", b"tx", b"agx", b"hosx", b"h\x0fst", b"rangx", b"accepX", b"upgradx", b"if\rmatch", b"forwardex",
            b"connectiox", b"retry\rafter", b"content\rtype", b"authorizatiox", b"content\rlength", b"http\x12-settings",
            b"accept\rencoding", b"content\rencoding", b"transfer\rencoding", b"proxy\rauthenticate", b"content\rdisposition",
            b"x-custom-very-long-header-name-over-32-bytes",
        ] {
            assert_eq!(classify_known_header(bad), None, "unexpected match for {:?}", bad);
        }

        // 3. HeaderIndex: single, absent, duplicates, and >254 slots
        let (buf, hs) = mk_pairs(&[(b"Host", b"example.com"), (b"Cookie", b"a=1"), (b"X-Custom", b"foo"), (b"cookie", b"b=2"), (b"User-Agent", b"marb/1"), (b"COOKIE", b"c=3")]);
        let idx = HeaderIndex::from_headers(&buf, &hs);
        th!(eq
            (idx.contains(KnownHeader::Host), idx.has_multiple(KnownHeader::Host), idx.get(KnownHeader::Host, &buf, &hs)) => (true, false, Some(b"example.com".as_slice()));
            (idx.contains(KnownHeader::Cookie), idx.has_multiple(KnownHeader::Cookie), idx.get(KnownHeader::Cookie, &buf, &hs)) => (true, true, Some(b"a=1".as_slice()));
            (idx.contains(KnownHeader::Authorization), idx.has_multiple(KnownHeader::Authorization), idx.get(KnownHeader::Authorization, &buf, &hs)) => (false, false, None);
            idx.get(KnownHeader::UserAgent, &buf, &hs) => Some(b"marb/1".as_slice());
            idx.get_all(KnownHeader::Host, &buf, &hs).collect::<Vec<_>>() => vec![b"example.com".as_slice()];
            idx.get_all(KnownHeader::Cookie, &buf, &hs).collect::<Vec<_>>() => vec![b"a=1".as_slice(), b"b=2", b"c=3"];
            idx.get_all(KnownHeader::Authorization, &buf, &hs).next() => None;
        );
        let mut pairs: Vec<(&[u8], &[u8])> = Vec::with_capacity(275);
        pairs.push((b"Accept", b"text/html"));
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

    #[test] fn leading_zero_default_port_authority_matching() {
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
            assert!(req(ok, &cfg, 1, false).is_ok(), "expected ok for {:?}", core::str::from_utf8(ok));
        }
        for bad in [
            b"GET http://example.com:0443/ HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"GET https://example.com:080/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET http://example.com:08080/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ] {
            assert_eq!(req(bad, &cfg, 1, false), Err(HostAuthorityMismatch), "expected mismatch for {:?}", core::str::from_utf8(bad));
        }
    }

    #[cfg(feature = "alloc")]
    #[test] fn intmap_intset_crud_growth_deletion_and_dos_resistance() {
        use marbhttp_header_secure::binary_http::{IntMap, IntSet};

        // 1. Lazy empty map & u64::MAX sentinel edge case
        let mut m: IntMap<u32> = IntMap::new();
        assert!(m.is_empty() && m.capacity() == 0);
        assert_eq!(m.get(0), None);
        assert_eq!(m.insert(u64::MAX, 99), None);
        assert_eq!((m.len(), m.capacity(), m.get(u64::MAX), m.get(0)), (1, 0, Some(&99), None));
        assert_eq!(m.insert(u64::MAX, 100), Some(99));
        *m.get_mut(u64::MAX).unwrap() += 1;
        assert_eq!(m.get(u64::MAX), Some(&101));
        assert_eq!(*m.get_or_insert_with(u64::MAX, || 0), 101);
        assert_eq!(m.remove(u64::MAX), Some(101));
        assert!(m.is_empty() && !m.contains_key(u64::MAX));

        // 2. Updates at exact 75% load-factor boundary must NOT grow capacity
        let mut m2 = IntMap::with_seed(0);
        for k in 0..12u64 { assert_eq!(m2.insert(k, k as u32), None); }
        let cap_at_12 = m2.capacity();
        assert_eq!((m2.len(), cap_at_12), (12, 16));
        for k in 0..12u64 {
            assert_eq!(m2.insert(k, (k as u32) + 10), Some(k as u32));
            assert_eq!(*m2.get_or_insert_with(k, || 999), (k as u32) + 10);
        }
        assert_eq!(m2.capacity(), cap_at_12);
        assert_eq!(m2.insert(12, 120), None);
        assert_eq!(m2.capacity(), 32);
        for k in 13..24u64 { assert_eq!(m2.insert(k, k as u32), None); }
        assert_eq!((m2.len(), m2.capacity()), (24, 32));
        for k in 0..24u64 { assert!(m2.insert(k, (k as u32) + 100).is_some()); }
        assert_eq!(m2.capacity(), 32);

        // 3. Backward-shift deletion chains, for_each_mut, try_for_each_mut, and clear
        let mut m3 = IntMap::with_seed(42);
        for k in 0..64u64 { assert_eq!(m3.insert(k, k * 2), None); }
        assert_eq!(m3.insert(u64::MAX, 7), None);
        for k in (0..64u64).step_by(2) { assert_eq!(m3.remove(k), Some(k * 2)); }
        assert_eq!(m3.len(), 33);
        for k in 0..64u64 { assert_eq!(m3.get(k).copied(), if k % 2 == 1 { Some(k * 2) } else { None }); }
        let mut visited = 0usize;
        m3.for_each_mut(|_, v| { *v += 1; visited += 1; });
        assert_eq!(visited, 33);
        assert_eq!(m3.get(u64::MAX), Some(&8));
        let err = m3.try_for_each_mut::<u8>(|k, _| if k == 1 { Err(1) } else { Ok(()) });
        assert_eq!(err, Err(1));
        for k in (1..64usize).step_by(2).rev() { let k = k as u64; assert_eq!(m3.remove(k), Some(k * 2 + 1)); }
        assert_eq!(m3.remove(u64::MAX), Some(8));
        assert!(m3.is_empty());
        assert_eq!(m3.insert(123, 456), None);
        m3.clear();
        assert!(m3.is_empty() && m3.get(123).is_none());

        // 4. IntSet CRUD + with_seed + u64::MAX
        let mut s = IntSet::with_seed(7);
        assert!(s.is_empty());
        for k in [0u64, 1, 42, u64::MAX] {
            assert!(s.insert(k));
            assert!(!s.insert(k));
            assert!(s.contains(k));
        }
        assert_eq!(s.len(), 4);
        for k in [u64::MAX, 42, 0, 1] {
            assert!(s.remove(k));
            assert!(!s.remove(k));
            assert!(!s.contains(k));
        }
        assert!(s.is_empty());

        // 5. Per-instance seeding & adversarial key distributions (sequential, strided, pow2 multiples, old-multiplier inverse)
        let (mut a, mut b) = (IntMap::new(), IntMap::new());
        for k in 0..32u64 { a.insert(k, k); b.insert(k, k); }
        let (mut ord_a, mut ord_b) = (Vec::new(), Vec::new());
        a.for_each_mut(|k, _| ord_a.push(k));
        b.for_each_mut(|k, _| ord_b.push(k));
        assert_ne!(ord_a, ord_b, "distinct IntMap::new() instances must use distinct per-instance seeds");

        const N: u64 = 4096;
        let patterns: [fn(u64) -> u64; 5] = [
            |i| i,
            |i| i.wrapping_mul(64),
            |i| i.wrapping_mul(4096),
            |i| i.wrapping_shl(32),
            // Keys that collided into bucket 0 under the old unkeyed multiplier 0x9e37_79b9_7f4a_7c15
            |i| (i << 32).wrapping_mul(0xf1de_83e1_9937_733d),
        ];
        for key_fn in patterns {
            let mut map = IntMap::new();
            for i in 0..N { assert_eq!(map.insert(key_fn(i), i as u32), None); }
            assert_eq!(map.len(), N as usize);
            for i in 0..N { assert_eq!(map.get(key_fn(i)), Some(&(i as u32))); }
            for i in (0..N).step_by(2) { assert_eq!(map.remove(key_fn(i)), Some(i as u32)); }
            assert_eq!(map.len(), (N / 2) as usize);
            for i in (1..N).step_by(2) { assert_eq!(map.get(key_fn(i)), Some(&(i as u32))); }
        }
    }

    #[test] fn cycle16_wave3_binary_http_host_huffman_arena_and_framing() {
        use binary_http::{
            encode_string_prefixed, huffman, validate_request, write_http1_request, write_http1_response, BinaryHttpError as BHE,
        };
        let cfg = SecureConfig::default();

        // 1. validate_response: reject forbidden :status 101, malformed statuses, duplicate/late pseudo, forbidden headers, 1xx/204 CL
        for bad_status in [b"101".as_slice(), b"099", b"600", b"20", b"2000", b"20a", b""] { assert_eq!(vresp(&[(b":status", bad_status)], &cfg), Err(BHE::InvalidPseudoHeader)); }
        for bad in [&[(b":status".as_slice(), b"200".as_slice()), (b":status", b"200")][..], &[(b"x-a", b"1"), (b":status", b"200")], &[(b"x-a", b"1")]] { assert_eq!(vresp(bad, &cfg), Err(BHE::InvalidPseudoHeader)); }
        for st in [b"100".as_slice(), b"103", b"204"] { assert_eq!(vresp(&[(b":status", st), (b"content-length", b"0")], &cfg), Err(BHE::HeaderSecurity(UnexpectedBody))); }
        for (k, v) in [(b"connection".as_slice(), b"keep-alive".as_slice()), (b"transfer-encoding", b"chunked"), (b"keep-alive", b"timeout=5"), (b"proxy-connection", b"keep-alive"), (b"upgrade", b"h2c"), (b"te", b"gzip")] {
            assert_eq!(vresp(&[(b":status", b"200"), (k, v)], &cfg), Err(BHE::ForbiddenHeader));
        }

        // 2. validate_trailers: reject te: trailers as well as host, content-length, and pseudo-headers
        for (k, v, exp) in [(b"te".as_slice(), b"trailers".as_slice(), BHE::ForbiddenHeader), (b"host", b"example.com", BHE::ForbiddenHeader), (b"content-length", b"0", BHE::ForbiddenHeader), (b":status", b"200", BHE::InvalidPseudoHeader)] {
            assert_eq!(vtrail(&[(k, v)], &cfg), Err(exp));
        }

        // 3. write_http1_response & write_http1_request negative, boundary, and fallback sink tests
        let mut out_arr = [0u8; 256];
        assert_eq!(write_http1_response(101, &[], &[], &mut SliceSink::new(&mut out_arr)), Err(BHE::InvalidPseudoHeader));
        assert_eq!(write_http1_response(200, &[hdr(99, 4, 0, 1)], b"abc", &mut SliceSink::new(&mut out_arr)), Err(BHE::HeaderSecurity(Parse(ParseError::Invalid))));
        for (k, v, exp) in [(b":pseudo".as_slice(), b"1".as_slice(), BHE::InvalidPseudoHeader), (b"X-Upper", b"1", BHE::InvalidHeaderName), (b"", b"1", BHE::InvalidHeaderName), (b"connection", b"close", BHE::ForbiddenHeader), (b"transfer-encoding", b"chunked", BHE::ForbiddenHeader), (b"x-crlf", b"a\r\nb", BHE::InvalidHeaderValue), (b"x-ows", b" val", BHE::InvalidHeaderValue), (b"x-ows2", b"val\t", BHE::InvalidHeaderValue)] {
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
        let mut nc_ok = NoClaimSink { buf: Vec::new(), cap: 256 };
        write_http1_request(ok_head.method, ok_head.authority, ok_head.path, ok_head.host, &okh[ok_head.regular_start..], &okb, &mut nc_ok).unwrap();
        assert_eq!(nc_ok.buf, b"GET /p HTTP/1.1\r\nhost: ex.com\r\nx-a: 1\r\n\r\n");
        let mut nc_small = NoClaimSink { buf: b"pre".to_vec(), cap: 12 };
        assert_eq!(write_http1_request(ok_head.method, ok_head.authority, ok_head.path, ok_head.host, &okh[ok_head.regular_start..], &okb, &mut nc_small), Err(BHE::BufferTooSmall));
        assert_eq!(nc_small.buf, b"pre");

        // 4. 17..=32B SWAR host_valid & >32B dot_mask_16 boundary sweep
        for sl in 17..=32usize {
            let mut valid = vec![b'a'; sl];
            valid[4] = b'.';
            valid[sl - 4] = b'.';
            assert!(host_valid(&valid), "expected valid host len={sl}");
            for pos in 1..sl - 2 {
                let mut dd = vec![b'a'; sl];
                dd[pos] = b'.';
                dd[pos + 1] = b'.';
                assert!(!host_valid(&dd), "double dot at pos={pos} len={sl} must fail");
            }
            let mut num_tld = vec![b'a'; sl];
            num_tld[sl - 4] = b'.';
            num_tld[sl - 3..].fill(b'1');
            assert!(!host_valid(&num_tld), "numeric TLD len={sl} must fail");
        }
        for long_len in [33usize, 48, 64, 80] {
            let mut h = vec![b'a'; long_len];
            for p in (10..long_len - 4).step_by(13) { h[p] = b'.'; }
            assert!(host_valid(&h));
            let mut bad = h.clone();
            bad[15] = b'.';
            bad[16] = b'.';
            assert!(!host_valid(&bad));
        }
        assert!(host_valid(b"127.0.0.1") && host_valid(b"127.0.0.1:8080") && host_valid(b"www.kittyhell.com:443"));

        // 5. Huffman decode_core & encode_string_prefixed (<=32, <=128, 129..=512, >512) round-trip + error paths
        for len in [0usize, 1, 3, 7, 8, 15, 16, 31, 32, 64, 128, 129, 256, 512, 513, 600] {
            let mut src = Vec::with_capacity(len);
            for i in 0..len { src.push(b'a' + (i % 26) as u8); }
            let mut enc_buf = [0u8; 700];
            let mut enc_sink = SliceSink::new(&mut enc_buf);
            encode_string_prefixed(&src, 7, 0x80, 0, true, &mut enc_sink).unwrap();
            let enc = enc_sink.as_slice();
            assert!(!enc.is_empty());
            #[cfg(feature = "alloc")]
            {
                let mut dec = Vec::new();
                let used = binary_http::decode_string_prefixed(enc, 7, 0x80, &mut dec, 1024).unwrap();
                assert_eq!((used, dec.as_slice()), (enc.len(), src.as_slice()));
            }
        }
        // Mixed fast + slow (>12-bit) Huffman symbols
        let mixed = b"hello\x00world\t\x7f\x80\xff!@#$%^&*()_+-=0123456789abcdefghijklmnopqrstuvwxyz";
        let mut menc_buf = [0u8; 256];
        let mut menc_sink = SliceSink::new(&mut menc_buf);
        huffman::huffman_encode_into(mixed, &mut menc_sink).unwrap();
        let menc = menc_sink.as_slice();
        let mut mdec = vec![0u8; mixed.len() + 8];
        let n = huffman::huffman_decode_into_slice(menc, &mut mdec).unwrap();
        assert_eq!(&mdec[..n], mixed.as_slice());
        assert_eq!(huffman::huffman_decode_into_slice(menc, &mut mdec[..mixed.len() - 1]), Err(huffman::HuffmanError::OutputTooLarge));
        #[cfg(feature = "alloc")]
        {
            let mut chunk_dec = Vec::new();
            huffman::huffman_decode(menc, &mut chunk_dec, mixed.len()).unwrap();
            assert_eq!(chunk_dec, mixed);
        }

        // 6. DynamicArena zero-redundant-reserve/memset invariants (insert, insert_from_self, compact, clear, evict_to)
        #[cfg(feature = "alloc")]
        {
            let mut arena: binary_http::DynamicArena<u32> = binary_http::DynamicArena::new(160);
            assert_eq!(arena.padded_buffer(), &[0u8; binary_http::FIELD_BLOCK_INLINE_PAD]);
            // Empty (b"", b"") entry keeps buffer() empty while padded_buffer() stays 32-byte readable.
            let id_empty = arena.insert(b"", b"", 0, true).unwrap();
            assert_eq!((id_empty, arena.len(), arena.size(), arena.buffer().len(), arena.get_newest(0)), (0, 1, binary_http::DYNAMIC_ENTRY_OVERHEAD, 0, Some((b"".as_slice(), b"".as_slice()))));
            assert_eq!(arena.padded_buffer(), &[0u8; binary_http::FIELD_BLOCK_INLINE_PAD]);
            arena.clear();
            assert!(arena.is_empty() && arena.padded_buffer() == [0u8; binary_http::FIELD_BLOCK_INLINE_PAD]);
            let id0 = arena.insert(b"content-type", b"application/json", 1, true).unwrap();
            assert_eq!(id0, 1);
            assert_eq!(arena.padded_buffer().len(), arena.buffer().len() + binary_http::FIELD_BLOCK_INLINE_PAD);
            let id1 = arena.insert_from_self(0, Some(b"text/plain"), 2).unwrap();
            assert_eq!(arena.get_absolute(id1), Some((b"content-type".as_slice(), b"text/plain".as_slice())));
            let id2 = arena.insert_from_self(0, None, 3).unwrap();
            assert_eq!(arena.get_absolute(id2), Some((b"content-type".as_slice(), b"text/plain".as_slice())));
            for i in 0..40u32 {
                let v = format!("val-{i:04}");
                arena.insert(b"x-hdr", v.as_bytes(), i, true).unwrap();
                assert_eq!(arena.padded_buffer().len(), arena.buffer().len() + binary_http::FIELD_BLOCK_INLINE_PAD);
            }
            arena.clear();
            assert!(arena.is_empty() && arena.padded_buffer() == [0u8; binary_http::FIELD_BLOCK_INLINE_PAD]);
            let id_after = arena.insert(b"host", b"example.com", 9, true).unwrap();
            assert_eq!(arena.get_absolute(id_after), Some((b"host".as_slice(), b"example.com".as_slice())));
            assert!(arena.insert(b"too-big", &[b'x'; 200], 0, true).is_none());
            assert!(arena.is_empty() && arena.padded_buffer() == [0u8; binary_http::FIELD_BLOCK_INLINE_PAD]);
        }

        // 7. FramingState::header_no_underscores & validate_preparsed_request_headers with 17..=32B names
        let raw = b"GET /index.html HTTP/1.1\r\nHost: www.kittyhell.com\r\nConnection: keep-alive\r\nUpgrade-Insecure-Requests: 1\r\nAccept-Encoding: gzip, deflate\r\n\r\n";
        let hs = [hdr(26, 4, 32, 17), hdr(51, 10, 63, 10), hdr(75, 25, 102, 1), hdr(105, 15, 122, 13)];
        let meta = validate_preparsed_request_headers(raw, &hs, &cfg, Some(sp(4, 11)), 1, Some(sp(0, 3))).unwrap();
        assert_eq!((meta.host.map(|s| s.as_slice(raw)), meta.should_keep_alive_request(1)), (Some(b"www.kittyhell.com".as_slice()), true));
        let mut fr = FramingState::new(&cfg);
        for &h in &hs { fr.header_no_underscores(raw, h.name, h.value, 1, true); }
        let meta2 = fr.finish(raw, Some(sp(0, 3)), Some(sp(4, 11)), 1, None).unwrap();
        assert_eq!(meta2.host, meta.host);
        let mut fr_oob = FramingState::new(&cfg);
        fr_oob.header_no_underscores(raw, sp(9999, 4), sp(0, 1), 1, true);
        assert_eq!(fr_oob.error(), Some(Parse(ParseError::Invalid)));

        // 8. Cycle 17 Wave 1: pub strict header name/value/pchar validators & single-pass >128B Huffman encoding
        use binary_http::{is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar};
        assert!(!is_valid_strict_header_name(b"") && is_valid_strict_header_value(b"") && is_valid_strict_pchar(b""));
        for len in 1..=40usize {
            let (n, v) = (vec![b'a'; len], vec![b'x'; len]);
            assert!(is_valid_strict_header_name(&n) && is_valid_strict_header_value(&v) && is_valid_strict_pchar(&v));
            let (mut up, mut us, mut ctl) = (n.clone(), n.clone(), v.clone());
            (up[len / 2], us[len - 1], ctl[len / 2]) = (b'Z', b'_', 0x7f);
            assert!(!is_valid_strict_header_name(&up) && !is_valid_strict_header_name(&us) && !is_valid_strict_header_value(&ctl));
            let (mut sp_l, mut sp_r) = (v.clone(), v.clone());
            (sp_l[0], sp_r[len - 1]) = (b' ', b'\t');
            assert!(!is_valid_strict_header_value(&sp_l) && !is_valid_strict_header_value(&sp_r));
        }
        assert!(is_valid_strict_header_name(b"x-v2!#$%&'*+.^`|~") && !is_valid_strict_pchar(b"/a%20b") && is_valid_strict_pchar(b"/v1/items?a=1&b=2"));
        // Single-pass >128B & >512B Huffman encoding: varint boundary crossing (140B->~100B), >512B, tight SliceSink, NoClaimSink, incompressible
        let h140 = b"a".repeat(140);
        let h600 = b"https://api.example.com/v1/items?page=1&limit=100&token=0123456789abcdef".repeat(9);
        let incomp = vec![0x00u8; 200];
        for src in [h140.as_slice(), h600.as_slice(), incomp.as_slice()] {
            let mut ref_buf = vec![0u8; src.len() + 16];
            let mut ref_sink = SliceSink::new(&mut ref_buf);
            let hlen = huffman::huffman_encoded_len(src);
            if hlen < src.len() { prefixed_int::encode_into(hlen as u64, 7, 0x80, &mut ref_sink).unwrap(); huffman::huffman_encode_into(src, &mut ref_sink).unwrap(); }
            else { prefixed_int::encode_into(src.len() as u64, 7, 0x00, &mut ref_sink).unwrap(); ref_sink.try_extend_from_slice(src).unwrap(); }
            let expected = ref_sink.as_slice();
            let mut gen_buf = vec![0u8; src.len() + 16];
            let mut gen_sink = SliceSink::new(&mut gen_buf);
            encode_string_prefixed(src, 7, 0x80, 0x00, true, &mut gen_sink).unwrap();
            assert_eq!(gen_sink.as_slice(), expected);
            // Tight SliceSink sized exactly to compressed output (triggers cold fallback when expected.len() < max_int + max_huff)
            let mut tight_buf = vec![0u8; expected.len()];
            let mut tight_sink = SliceSink::new(&mut tight_buf);
            encode_string_prefixed(src, 7, 0x80, 0x00, true, &mut tight_sink).unwrap();
            assert_eq!(tight_sink.as_slice(), expected);
            // NoClaimSink + atomic overflow rollback
            let mut nc = NoClaimSink { buf: Vec::new(), cap: expected.len() };
            encode_string_prefixed(src, 7, 0x80, 0x00, true, &mut nc).unwrap();
            assert_eq!(nc.buf.as_slice(), expected);
            let mut nc_ov = NoClaimSink { buf: b"pre".to_vec(), cap: 3 + expected.len() - 1 };
            assert_eq!(encode_string_prefixed(src, 7, 0x80, 0x00, true, &mut nc_ov), Err(SinkOverflow));
            assert_eq!(nc_ov.buf, b"pre");
        }
    }
    #[test] fn cycle18_canonical_priority_known_header_and_encode_error() {
        // 1. KnownHeader: Display, AsRef<str>, AsRef<[u8]> across all 64 canonical variants.
        for kh in KnownHeader::ALL {
            let s: &str = kh.as_ref();
            let b: &[u8] = kh.as_ref();
            assert_eq!(format!("{kh}"), kh.as_str());
            assert_eq!(s, kh.as_str());
            assert_eq!(b, kh.as_bytes());
        }
        assert_eq!((format!("{}", KnownHeader::ContentType), AsRef::<str>::as_ref(&KnownHeader::Host), AsRef::<[u8]>::as_ref(&KnownHeader::Te)), ("content-type".into(), "host", b"te".as_slice()));

        // 2. ExtensiblePriority: root re-export identity, constructors, RFC 9218/9651 vectors, and atomic encode.
        let _: fn(ExtensiblePriority) -> binary_http::ExtensiblePriority = |p| p;
        assert_eq!(ExtensiblePriority::default(), ExtensiblePriority::DEFAULT);
        assert_eq!((ExtensiblePriority::DEFAULT.urgency, ExtensiblePriority::DEFAULT.incremental), (3, false));
        assert_eq!(ExtensiblePriority::new(99, true), ExtensiblePriority { urgency: 7, incremental: true });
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
            assert_eq!(ExtensiblePriority::parse(raw), expected);
            assert_eq!(ExtensiblePriority::try_parse(raw), expected);
            assert_eq!(ExtensiblePriority::parse_or_default(raw), expected.unwrap_or_default());
        }
        for u in 0..=7u8 {
            for inc in [false, true] {
                let p = ExtensiblePriority::new(u, inc);
                let mut buf = [0u8; 6];
                let mut sink = SliceSink::new(&mut buf);
                let n = p.encode(&mut sink).unwrap();
                assert_eq!(ExtensiblePriority::try_parse(sink.as_slice()), Some(p));
                assert_eq!(ExtensiblePriority::parse(sink.as_slice()), Some(p));
                if n > 0 {
                    let mut ov_buf = [0u8; 8];
                    let mut ov = SliceSink::new(&mut ov_buf[..2 + n - 1]);
                    ov.try_extend_from_slice(b"ok").unwrap();
                    assert_eq!(p.encode(&mut ov), Err(SinkOverflow));
                    assert_eq!(ov.as_slice(), b"ok");
                }
            }
        }
        let mut clamp_buf = [0u8; 6];
        let mut clamp_sink = SliceSink::new(&mut clamp_buf);
        assert_eq!(ExtensiblePriority { urgency: 12, incremental: false }.encode(&mut clamp_sink), Ok(3));
        assert_eq!(clamp_sink.as_slice(), b"u=7");

        // 3. Http1EncodeError: #[non_exhaustive] match, Display, Error::source, From conversions, and overflow.
        let e_sec = Http1EncodeError::from(SecureError::MissingHost);
        let e_ov = Http1EncodeError::from(SinkOverflow);
        assert!(matches!(e_sec, Http1EncodeError::Security(SecureError::MissingHost)));
        assert!(matches!(e_ov, Http1EncodeError::BufferTooSmall));
        let tag = |e: Http1EncodeError| match e { Http1EncodeError::Security(_) => 1u8, Http1EncodeError::BufferTooSmall => 2, _ => 0 };
        assert_eq!((tag(e_sec), tag(e_ov)), (1, 2));
        assert!(!format!("{e_sec}").is_empty() && !format!("{e_ov}").is_empty());
        assert!(core::error::Error::source(&e_sec).is_some() && core::error::Error::source(&e_ov).is_none());
        let mut tiny = [0u8; 4];
        assert_eq!(encode_http1_request_head(b"GET", b"/", &[(b"Host", b"ex.com")], &SecureConfig::new(), &mut SliceSink::new(&mut tiny)), Err(Http1EncodeError::BufferTooSmall));
        assert_eq!(encode_http1_response_head(200, &[], &SecureConfig::new(), &mut SliceSink::new(&mut tiny)), Err(Http1EncodeError::BufferTooSmall));
    }
    #[test] fn security_case_insensitive_trusted_host_port_len_and_sink_regressions() {
        let cfg = SecureConfig::default();
        let parse_hdrs = |raw: &[u8]| -> (Span, Span, Vec<Header>) {
            let sp1 = raw.iter().position(|&b| b == b' ').unwrap();
            let sp2 = raw[sp1 + 1..].iter().position(|&b| b == b' ').unwrap() + sp1 + 1;
            let mut pos = raw[sp2..].windows(2).position(|w| w == b"\r\n").unwrap() + sp2 + 2;
            let mut hs = Vec::new();
            while pos + 2 <= raw.len() && &raw[pos..pos + 2] != b"\r\n" {
                let col = raw[pos..].iter().position(|&b| b == b':').unwrap() + pos;
                let eol = raw[col..].windows(2).position(|w| w == b"\r\n").unwrap() + col;
                let mut vs = col + 1;
                while vs < eol && matches!(raw[vs], b' ' | b'\t') { vs += 1; }
                let mut ve = eol;
                while ve > vs && matches!(raw[ve - 1], b' ' | b'\t') { ve -= 1; }
                hs.push(hdr(pos as u32, (col - pos) as u32, vs as u32, (ve - vs) as u32));
                pos = eol + 2;
            }
            (sp(0, sp1 as u32), sp((sp1 + 1) as u32, (sp2 - sp1 - 1) as u32), hs)
        };
        let check_both = |raw: &[u8]| {
            let (m, p, hs) = parse_hdrs(raw);
            let r_trusted = validate_preparsed_request_headers(raw, &hs, &cfg, Some(p), 1, Some(m));
            let r_strict = validate_request_headers_strict(raw, &hs, &cfg, Some(p), 1, Some(m));
            assert_eq!(r_trusted, r_strict, "trusted vs strict mismatch on {:?}", core::str::from_utf8(raw));
            r_trusted
        };

        // 1. Mixed-case Host & security-critical headers on trusted & strict paths
        for name in ["Host", "HOST", "hOsT", "HoSt", "host"] {
            let raw = format!("GET / HTTP/1.1\r\n{name}: example.com\r\n\r\n");
            let meta = check_both(raw.as_bytes()).unwrap();
            assert_eq!(meta.host.unwrap().get(raw.as_bytes()), Some(b"example.com".as_slice()));
        }
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nHost: a.com\r\nhOsT: b.com\r\n\r\n"), Err(DuplicateHost));
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nHOST: a.com\r\nhost: a.com\r\n\r\n"), Err(DuplicateHost));
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nhOsT: bad host\r\n\r\n"), Err(MalformedHost));
        let meta_conn = check_both(b"GET / HTTP/1.1\r\nhOsT: example.com\r\ncOnNeCtIoN: keep-alive\r\n\r\n").unwrap();
        assert!(meta_conn.connection.has_keep_alive());
        let meta_close = check_both(b"GET / HTTP/1.1\r\nHOST: example.com\r\nCONNECTION: close\r\n\r\n").unwrap();
        assert!(meta_close.connection.has_close());
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nHost: example.com\r\ncOnNeCtIoN: host\r\n\r\n"), Err(ConnectionListsFramingHeader));
        let meta_cl = check_both(b"POST / HTTP/1.1\r\nHost: example.com\r\ncOnTeNt-LeNgTh: 12\r\n\r\n").unwrap();
        assert_eq!(meta_cl.content_length, Some(12));
        let meta_te = check_both(b"POST / HTTP/1.1\r\nHost: example.com\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n").unwrap();
        assert!(meta_te.is_chunked);
        assert_eq!(check_both(b"POST / HTTP/1.1\r\nHost: example.com\r\ncOnTeNt-LeNgTh: 5\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n"), Err(ContentLengthAndTransferEncoding));
        let meta_h2c = check_both(b"GET / HTTP/1.1\r\nHost: example.com\r\ncOnNeCtIoN: Upgrade, HTTP2-Settings\r\nuPgRaDe: h2c\r\nhTtP2-sEtTiNgS: AAMAAABkAAQAAP__\r\n\r\n").unwrap();
        assert!(meta_h2c.h2c_upgrade && meta_h2c.upgrade.is_some());
        let meta_exp = check_both(b"POST / HTTP/1.1\r\nHost: example.com\r\neXpEcT: 100-continue\r\n\r\n").unwrap();
        assert!(meta_exp.expect_100_continue);
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nHost: example.com\r\nContent_Length: 5\r\n\r\n"), Err(UnderscoreInHeaderName));
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nHost: example.com\r\nX_Custom: 1\r\n\r\n"), Err(UnderscoreInHeaderName));

        // 1b. Force scan_trusted_headers (bypassing try_validate_trusted_req_fast via >16B header name and strict_crlf=false)
        let cfg_relaxed_crlf = cfg.with_strict_crlf(false);
        for name in ["Host", "HOST", "hOsT", "HoSt", "host"] {
            let raw = format!("GET / HTTP/1.1\r\nX-Long-Header-Name-123: ok\r\n{name}: example.com\r\ncOnNeCtIoN: keep-alive\r\n\r\n");
            let meta = check_both(raw.as_bytes()).unwrap();
            assert_eq!(meta.host.unwrap().get(raw.as_bytes()), Some(b"example.com".as_slice()));
            assert!(meta.connection.has_keep_alive());
            let (m, p, hs) = parse_hdrs(raw.as_bytes());
            let r_t = validate_preparsed_request_headers(raw.as_bytes(), &hs, &cfg_relaxed_crlf, Some(p), 1, Some(m));
            let r_s = validate_request_headers_strict(raw.as_bytes(), &hs, &cfg_relaxed_crlf, Some(p), 1, Some(m));
            assert_eq!(r_t, r_s);
            assert_eq!(r_t.unwrap().host.unwrap().get(raw.as_bytes()), Some(b"example.com".as_slice()));
        }
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nX-Long-Header-Name-123: ok\r\nHost: a.com\r\nhOsT: b.com\r\n\r\n"), Err(DuplicateHost));
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nX-Long-Header-Name-123: ok\r\nhOsT: bad host\r\n\r\n"), Err(MalformedHost));
        assert_eq!(check_both(b"GET / HTTP/1.1\r\nX-Long-Header-Name-123: ok\r\nHOST: example.com\r\ncOnNeCtIoN: host\r\n\r\n"), Err(ConnectionListsFramingHeader));

        // 2. host_valid & parse_authority_bytes: hostname <= 255 validated separately from :port
        let mk_host = |len: usize| -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            while out.len() < len {
                let rem = len - out.len();
                let seg = if rem <= 63 { rem } else { 62.min(rem - 2) };
                out.extend(core::iter::repeat_n(b'a', seg));
                if out.len() < len { out.push(b'.'); }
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
            assert_eq!(host_valid(&v), expect_ok, "host_valid failed for hlen={hlen} port={port:?}");
            let pa = uri::parse_authority_bytes(&v);
            assert_eq!(pa.is_ok(), expect_ok, "parse_authority_bytes failed for hlen={hlen} port={port:?}");
            if let Ok(a) = pa {
                assert_eq!((a.host_slice(&v).len(), a.port()), (hlen, expect_port));
            }
        }
        // 253B host with trailing dot (254B) + :65535, percent-encoded 253B host + :65535, and request-target forms
        let mut h253_dot = mk_host(253);
        h253_dot.extend_from_slice(b".:65535");
        assert!(host_valid(&h253_dot));
        assert_eq!(uri::parse_authority_bytes(&h253_dot).unwrap().port(), Some(65535));
        let mut h253_pct = mk_host(253);
        h253_pct[..3].copy_from_slice(b"%2d");
        h253_pct.extend_from_slice(b":65535");
        assert!(host_valid(&h253_pct));
        assert_eq!(uri::parse_authority_bytes(&h253_pct).unwrap().port(), Some(65535));
        let mut auth_target = mk_host(253);
        auth_target.extend_from_slice(b":65535");
        let parsed_auth = uri::parse_target_bytes(&auth_target).unwrap();
        assert_eq!((parsed_auth.form(), parsed_auth.port()), (uri::TargetForm::Authority, Some(65535)));
        let mut abs_target = b"http://".to_vec();
        abs_target.extend_from_slice(&auth_target);
        abs_target.extend_from_slice(b"/ok");
        let parsed_abs = uri::parse_target_bytes(&abs_target).unwrap();
        assert_eq!((parsed_abs.form(), parsed_abs.port(), parsed_abs.path_slice(&abs_target)), (uri::TargetForm::Absolute, Some(65535), Some(b"/ok".as_slice())));

        // 3. ByteSink Vec<u8> vs SliceSink parity (no zero-fill regression)
        #[cfg(feature = "alloc")]
        {
            let mut sbuf = [0u8; 256];
            let mut ss = SliceSink::new(&mut sbuf);
            let mut vv = Vec::new();
            let hdrs = [(b"Host".as_slice(), b"api.example.com".as_slice()), (b"Accept", b"application/json")];
            let n1 = encode_http1_request_head(b"GET", b"/v1/items", &hdrs, &cfg, &mut ss).unwrap();
            let n2 = encode_http1_request_head(b"GET", b"/v1/items", &hdrs, &cfg, &mut vv).unwrap();
            assert_eq!((n1, ss.as_slice()), (n2, vv.as_slice()));

            let mut rbuf = [0u8; 256];
            let mut rs = SliceSink::new(&mut rbuf);
            let mut rv = Vec::new();
            let rn1 = encode_http1_response_head(200, &[(b"Content-Type", b"text/plain")], &cfg, &mut rs).unwrap();
            let rn2 = encode_http1_response_head(200, &[(b"Content-Type", b"text/plain")], &cfg, &mut rv).unwrap();
            assert_eq!((rn1, rs.as_slice()), (rn2, rv.as_slice()));

            let long_val = b"https://cdn.example.com/assets/app/bundle-0123456789abcdef.js?v=42&lang=en-US&enc=br".repeat(8);
            let mut h_slice_buf = [0u8; 1024];
            let mut h_slice = SliceSink::new(&mut h_slice_buf);
            let mut h_vec = Vec::new();
            assert_eq!(huffman::huffman_encode_shorter(&long_val, &mut h_slice), huffman::huffman_encode_shorter(&long_val, &mut h_vec));
            assert_eq!(h_slice.as_slice(), h_vec.as_slice());

            let mut p_slice_buf = [0u8; 1024];
            let mut p_slice = SliceSink::new(&mut p_slice_buf);
            let mut p_vec = Vec::new();
            binary_http::encode_string_prefixed(&long_val, 7, 0x80, 0, true, &mut p_slice).unwrap();
            binary_http::encode_string_prefixed(&long_val, 7, 0x80, 0, true, &mut p_vec).unwrap();
            assert_eq!(p_slice.as_slice(), p_vec.as_slice());
        }
    }
    #[test] fn cycle19_wave3_security_correctness_and_swar_regressions() {
        use binary_http::{write_http1_request, write_http1_response, BinaryHttpError as BHE, ExtensiblePriority, is_valid_strict_pchar};
        let cfg = SecureConfig::new();

        // 1a. write_http1_request rejects malformed targets and duplicate Host headers
        let mut out = [0u8; 512];
        let mk_req = |method: &[u8], target: Option<&[u8]>, authority: Option<&[u8]>, host: Option<&[u8]>, regular: &[(&[u8], &[u8])]| {
            let mut buf = Vec::new();
            let mut add = |s: &[u8]| { let o = buf.len() as u32; buf.extend_from_slice(s); sp(o, s.len() as u32) };
            let m = add(method);
            let t = target.map(&mut add);
            let a = authority.map(&mut add);
            let h = host.map(&mut add);
            let mut hs = Vec::with_capacity(regular.len());
            for &(n, v) in regular { let (ns, vs) = (add(n), add(v)); hs.push(Header { name: ns, value: vs }); }
            (buf, m, a, t, h, hs)
        };
        for (method, target, authority) in [
            (b"GET".as_slice(), b"//evil.com/path".as_slice(), Some(b"a.com".as_slice())),
            (b"GET", b"relative/path", Some(b"a.com")),
            (b"GET", b"*", Some(b"a.com")),
            (b"GET", b"/bad%ZZpct", Some(b"a.com")),
            (b"GET", b"/frag#no", Some(b"a.com")),
            (b"GET", b"/sp ace", Some(b"a.com")),
            (b"GET", b"http://bad host/p", Some(b"a.com")),
        ] {
            let (b, m, a, t, h, hs) = mk_req(method, Some(target), authority, None, &[]);
            let mut sink = SliceSink::new(&mut out);
            assert_eq!(write_http1_request(m, a, t, h, &hs, &b, &mut sink), Err(BHE::HeaderSecurity(MalformedRequestTarget)), "should reject target {target:?} for {method:?}");
        }
        // CONNECT with :path is rejected as InvalidPseudoHeader
        {
            let (b, m, a, t, h, hs) = mk_req(b"CONNECT", Some(b"/not-authority"), Some(b"a.com:443"), None, &[]);
            assert_eq!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)), Err(BHE::InvalidPseudoHeader));
        }
        // Valid targets succeed
        for (method, target, authority) in [
            (b"GET".as_slice(), Some(b"/ok/path?q=1".as_slice()), Some(b"a.com".as_slice())),
            (b"OPTIONS", Some(b"*"), Some(b"a.com")),
            (b"CONNECT", None, Some(b"example.com:443")),
        ] {
            let (b, m, a, t, h, hs) = mk_req(method, target, authority, None, &[]);
            assert!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)).is_ok());
        }
        // Duplicate Host prevention across authority, explicit host, and regular headers
        {
            let (b, m, a, t, h, hs) = mk_req(b"GET", Some(b"/"), Some(b"a.com"), None, &[(b"host", b"b.com")]);
            assert_eq!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)), Err(BHE::HeaderSecurity(DuplicateHost)));
            let (b, m, a, t, h, hs) = mk_req(b"GET", Some(b"/"), None, Some(b"a.com"), &[(b"host", b"a.com"), (b"host", b"b.com")]);
            assert_eq!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)), Err(BHE::HeaderSecurity(DuplicateHost)));
            // Single host in regular with host=Some is allowed
            let (b, m, a, t, h, hs) = mk_req(b"GET", Some(b"/"), None, Some(b"a.com"), &[(b"host", b"a.com")]);
            assert!(write_http1_request(m, a, t, h, &hs, &b, &mut SliceSink::new(&mut out)).is_ok());
        }

        // 1b. write_http1_response rejects Content-Length on 1xx and 204
        for status in [100u16, 102, 103, 204] {
            let (b, hs) = mk_pairs(&[(b"content-length", b"0")]);
            assert_eq!(
                write_http1_response(status, &hs, &b, &mut SliceSink::new(&mut out)),
                Err(BHE::HeaderSecurity(UnexpectedBody)),
                "should reject Content-Length on {status}"
            );
            let (b, hs) = mk_pairs(&[(b"x-ok", b"1")]);
            assert!(write_http1_response(status, &hs, &b, &mut SliceSink::new(&mut out)).is_ok());
        }
        for status in [200u16, 201, 304, 404] {
            let (b, hs) = mk_pairs(&[(b"content-length", b"5")]);
            assert!(write_http1_response(status, &hs, &b, &mut SliceSink::new(&mut out)).is_ok());
        }

        // 1c. RFC 9651 ExtensiblePriority duplicate key reset, strict grammar, and multi-header parsing
        assert_eq!(ExtensiblePriority::parse(b"u=1, u=9"), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse(b"u=1, u=?1"), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse(b"u=1, u"), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse(b"u=1, u=\"1\""), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse(b"i, i=42"), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse(b"i=?1, i=\"x\""), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse(b"i=?1, i=?0"), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse(b"u=1, i, u=5"), Some(ExtensiblePriority { urgency: 5, incremental: true }));
        assert_eq!(
            ExtensiblePriority::parse(b"u=2;foo=bar, i=?1;baz=\"hello\\\"\", x=(1 2 \"a\"), b=:AQID:, d=1.5, t=foo/bar"),
            Some(ExtensiblePriority { urgency: 2, incremental: true })
        );
        for bad in [
            b"u=1,".as_slice(), b", u=1", b"u=1, , i", b"u = 1", b"u= 1", b"u =1", b"u=1 ;a=1",
            b"U=1", b"I=?1", b"x=\"\\a\"", b"x=\"unterm", b"i=?2", b"i=?", b"u=1a", b"u=",
            b"u=--1", b"u=1.2.3", b"u=1;=1", b"b=:abc", b"b=:ab!:", b"l=(1 2",
        ] {
            assert_eq!(ExtensiblePriority::parse(bad), None, "should reject invalid RFC 9651 dictionary {bad:?}");
        }
        assert_eq!(ExtensiblePriority::parse_headers([b"u=1".as_slice(), b"i".as_slice()]), Some(ExtensiblePriority { urgency: 1, incremental: true }));
        assert_eq!(ExtensiblePriority::parse_headers([b"u=1".as_slice(), b"u=9".as_slice()]), Some(ExtensiblePriority::DEFAULT));
        assert_eq!(ExtensiblePriority::parse_headers([b"u=1".as_slice(), b"u=1,".as_slice()]), None);
        assert_eq!(ExtensiblePriority::parse_headers_or_default([b"u=1".as_slice(), b"u=1,".as_slice()]), ExtensiblePriority::DEFAULT);
        assert_eq!(ExtensiblePriority::parse_headers(core::iter::empty::<&[u8]>()), Some(ExtensiblePriority::DEFAULT));

        // 1d. Huffman encoder never clobbers trailing bytes past encoded output length
        let corpus = b"GET /v1/users/profile?include=roles&lang=en-US&enc=br HTTP/1.1\r\nHost: api.example.com";
        for len in 0..=64 {
            let input = &corpus[..len];
            let elen = huffman::huffman_encoded_len(input);
            for extra in [0usize, 1, 2, 3, 4, 8, 16] {
                let mut buf = vec![0xA5u8; elen + extra];
                let written = huffman::huffman_encode_into_slice(input, &mut buf).unwrap();
                assert_eq!(written, elen);
                assert!(buf[written..].iter().all(|&b| b == 0xA5), "clobbered trailing bytes for len={len} extra={extra}");
                #[cfg(feature = "alloc")]
                {
                    let mut dec = Vec::new();
                    huffman::huffman_decode(&buf[..written], &mut dec, len + 8).unwrap();
                    assert_eq!(dec.as_slice(), input);
                }
            }
            if elen > 0 {
                let mut short = vec![0xA5u8; elen - 1];
                assert_eq!(huffman::huffman_encode_into_slice(input, &mut short), None);
            }
        }

        // 1e. verify_http1_request_head parity (trailing body > max_head & bare LF)
        let small_cfg = cfg.with_max_head(64);
        let head = b"GET / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 100\r\n\r\n";
        assert!(head.len() <= 64);
        let mut with_body = head.to_vec();
        with_body.extend(core::iter::repeat_n(b'x', 100));
        assert!(with_body.len() > 64);
        let vo = binary_http::verify_http1_request_head(&with_body, &small_cfg).unwrap();
        assert_eq!(vo.consumed, head.len());
        assert_eq!(vo.content_length, Some(100));

        let too_big = b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n";
        assert!(too_big.len() > 64);
        assert_eq!(binary_http::verify_http1_request_head(too_big, &small_cfg), Err(TooLarge));

        let lax_cfg = cfg.with_strict_crlf(false);
        for bare_lf in [
            b"GET / HTTP/1.1\nHost: a.com\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: a.com\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\n\n",
            b"GET / HTTP/1.1\nHost: a.com\n\n",
        ] {
            assert_eq!(binary_http::verify_http1_request_head(bare_lf, &cfg), Err(BareLineEnding));
            let v_lax = binary_http::verify_http1_request_head(bare_lf, &lax_cfg).unwrap();
            assert_eq!(v_lax.consumed, bare_lf.len());
            assert_eq!(v_lax.version, 1);
        }

        // 2. Vectorized is_valid_strict_pchar exhaustive equivalence across lengths 0..=64 and all 256 byte values
        let pchar_oracle = |s: &[u8]| s.iter().all(|&b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?'));
        for len in 0..=64 {
            let mut s = vec![b'a'; len];
            assert!(is_valid_strict_pchar(&s));
            if len > 0 {
                let mut positions = vec![0, len - 1, len / 2];
                for p in [3, 4, 7, 8, 15, 16, 31, 32] { if p < len { positions.push(p); } }
                positions.sort_unstable();
                positions.dedup();
                for &pos in &positions {
                    for b in 0u8..=255 {
                        s[pos] = b;
                        assert_eq!(is_valid_strict_pchar(&s), pchar_oracle(&s), "pchar mismatch at len={len} pos={pos} b=0x{b:02x}");
                    }
                    s[pos] = b'a';
                }
            }
        }

        // 3. SWAR classify_known_header exactness (case-insensitivity + no '-'/'2' control-char false positives)
        for kh in KnownHeader::ALL {
            let lower = kh.as_str().as_bytes();
            assert_eq!(classify_known_header(lower), Some(kh));
            let upper: Vec<u8> = lower.iter().map(|b| b.to_ascii_uppercase()).collect();
            assert_eq!(classify_known_header(&upper), Some(kh));
            let mixed: Vec<u8> = lower.iter().enumerate().map(|(i, b)| if i & 1 == 0 { b.to_ascii_uppercase() } else { *b }).collect();
            assert_eq!(classify_known_header(&mixed), Some(kh));
        }
        for bad in [
            b"content\rlength".as_slice(),
            b"http\x12-settings",
            b"x\rforwarded\rfor",
            b"accept\rencoding",
            b"transfer\rencoding",
        ] {
            assert_eq!(classify_known_header(bad), None, "SWAR false positive on {bad:?}");
        }

        // 4. Fast absolute-form & bracketed IPv6 URI/host validation parity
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
            assert_eq!(uri::parse_target_bytes(raw).is_ok(), expect_ok, "parse_target_bytes mismatch for {raw:?}");
        }
        assert!(host_valid(b"[2001:db8::1]:443"));
        assert!(host_valid(b"[::1]"));
        assert!(!host_valid(b"[::1"));
        assert!(!host_valid(b"[::1]:70000"));
        assert!(!host_valid(b"[gggg::1]"));
    }

    #[test]
    fn single_pass_uri_and_field_block_ergonomics() {
        // 1. Single-pass path/query parsing across every length tier (2..=80) and '?' position
        for len in [2usize, 5, 15, 16, 17, 24, 31, 32, 33, 48, 64, 65, 80] {
            let mut plain = vec![b'a'; len];
            plain[0] = b'/';
            let t = uri::parse_target_bytes(&plain).unwrap();
            assert_eq!((t.form(), t.path_slice(&plain), t.query_slice(&plain)), (uri::TargetForm::Origin, Some(plain.as_slice()), None));

            for qpos in [1usize, len / 2, len - 1] {
                let mut with_q = plain.clone();
                with_q[qpos] = b'?';
                if qpos + 2 < len { with_q[qpos + 2] = b'?'; } // second '?' stays inside query
                let tq = uri::parse_target_bytes(&with_q).unwrap();
                assert_eq!((tq.path_slice(&with_q), tq.query_slice(&with_q)), (Some(&with_q[..qpos]), Some(&with_q[qpos + 1..])));
            }
        }
        // Percent-encoding before and after '?' across hybrid/scalar fallback paths
        for raw in [
            b"/a%20b?k=%2F1".as_slice(),
            b"/0123456789abcdef%20path?q=1&b=%2B2".as_slice(),
            b"/0123456789abcdef?q=%20val_0123456789abcdef".as_slice(),
            b"/0123456789abcdef0123456789abcdef%20x?y=1".as_slice(),
        ] {
            let q = raw.iter().position(|&b| b == b'?').unwrap();
            let t = uri::parse_target_bytes(raw).unwrap();
            assert_eq!((t.path_slice(raw), t.query_slice(raw)), (Some(&raw[..q]), Some(&raw[q + 1..])));
        }
        // Invalid byte after '?' must still be rejected
        assert_eq!(uri::parse_target_bytes(b"/0123456789abcdef?bad space"), Err(MalformedRequestTarget));
        assert_eq!(uri::parse_target_bytes(b"/a?bad\x01"), Err(MalformedRequestTarget));

        // 2. Single-pass authority-form target parsing & rejections
        for (raw, kind, host, port) in [
            (b"example.com:443".as_slice(), uri::HostKind::RegName, b"example.com".as_slice(), 443u16),
            (b"127.0.0.1:8080".as_slice(), uri::HostKind::Ipv4, b"127.0.0.1".as_slice(), 8080),
            (b"[::1]:8443".as_slice(), uri::HostKind::Ipv6, b"[::1]".as_slice(), 8443),
            (b"example.com.:443".as_slice(), uri::HostKind::RegName, b"example.com.".as_slice(), 443),
            (b"exa%20mple.com:443".as_slice(), uri::HostKind::RegName, b"exa%20mple.com".as_slice(), 443),
        ] {
            let t = uri::parse_target_bytes(raw).unwrap();
            let a = t.authority().unwrap();
            assert_eq!((t.form(), a.kind(), a.host_slice(raw), a.port()), (uri::TargetForm::Authority, kind, host, Some(port)));
        }
        for bad in [
            b"example.com".as_slice(),
            b"example.com:".as_slice(),
            b":443".as_slice(),
            b"[::1]".as_slice(),
            b"[::1]:".as_slice(),
            b"[::1]:443/x".as_slice(),
            b"example.com:443/x".as_slice(),
            b"example.com/x:443".as_slice(),
            b"example.com?q=1:443".as_slice(),
            b"0x7f.0.0.1:80".as_slice(),
        ] {
            assert_eq!(uri::parse_target_bytes(bad), Err(MalformedRequestTarget), "expected Err for {bad:?}");
        }

        // 3. FieldBlock::push_span_header_flags & iter_with_flags
        #[cfg(feature = "alloc")]
        {
            use binary_http::{FieldBlock, PROV_NEVER_INDEXED, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE};
            let mut fb = FieldBlock::new();
            let (ns, vs) = (fb.append_bytes(b":path"), fb.append_bytes(b"/ok"));
            fb.push_span_header_flags(Header { name: ns, value: vs }, PROV_VALID_NAME | PROV_VALID_VALUE | PROV_VALID_PCHAR);
            let (ns2, vs2) = (fb.append_bytes(b"authorization"), fb.append_bytes(b"Bearer tok"));
            fb.push_span_header_flags(Header { name: ns2, value: vs2 }, PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN | PROV_NEVER_INDEXED);
            let prov = fb.validation_provenance();
            assert_eq!((prov.valid_name, prov.valid_value, prov.non_forbidden, prov.valid_pchar), (0b11, 0b11, 0b10, 0b01));
            let items: Vec<_> = fb.iter_with_flags().collect();
            assert_eq!(items, vec![(b":path".as_slice(), b"/ok".as_slice(), false), (b"authorization".as_slice(), b"Bearer tok".as_slice(), true)]);
        }

        // 4. 13-bit 4x Huffman fast path (exact-sized slice, flags, 256B Vec decode) & FieldBlock 2-byte prefixed string
        {
            use huffman::{
                huffman_decode_into_slice_checked, huffman_encode_into, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE, HUFF_FLAG_HAS_OWS, HUFF_FLAG_HAS_UNDERSCORE, HUFF_FLAG_LOWER_TCHAR,
            };
            let samples: &[(&[u8], u8)] = &[
                (b"", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR),
                (b"x-custom-hdr", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_NAME | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_LOWER_TCHAR),
                (b"x_under_score", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR | HUFF_FLAG_HAS_UNDERSCORE | HUFF_FLAG_LOWER_TCHAR),
                (b"gzip, deflate, br", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_HAS_OWS),
                (b" leading-space", HUFF_FLAG_HAS_OWS),
                (b"trailing-space ", HUFF_FLAG_HAS_OWS),
                (b"/api/v2/items/12345?filter=active&sort=asc&limit=50", HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR),
            ];
            for &(plain, exp_flags) in samples {
                let mut enc_buf = [0u8; 128];
                let mut sink = SliceSink::new(&mut enc_buf);
                huffman_encode_into(plain, &mut sink).unwrap();
                let enc = sink.as_slice();
                // Exact-sized slice (exercises 1x/tail fallback when out.len() < 2)
                let mut exact = [0u8; 128];
                let (n, f) = huffman_decode_into_slice_checked(enc, &mut exact[..plain.len()]).unwrap();
                assert_eq!((&exact[..n], f), (plain, exp_flags), "exact mismatch for {plain:?}");
                // Padded slice (exercises full fast path)
                let mut padded = [0u8; 160];
                let (n2, f2) = huffman_decode_into_slice_checked(enc, &mut padded).unwrap();
                assert_eq!((&padded[..n2], f2), (plain, exp_flags), "padded mismatch for {plain:?}");
            }
            #[cfg(feature = "alloc")]
            {
                use binary_http::{FieldBlock, FIELD_BLOCK_INLINE_PAD, PROV_NEVER_INDEXED, PROV_VALID_NAME, PROV_VALID_VALUE};
                // 200B ASCII string hits the 256B fast path in huffman_decode and 2-byte prefixed int in FieldBlock
                let long_val = b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 ".repeat(2);
                let mut wire = Vec::new();
                binary_http::encode_string_prefixed(&long_val, 7, 0x80, 0, true, &mut wire).unwrap();
                assert!(wire.len() > 100);
                let mut dec = Vec::new();
                let mut enc_only = Vec::new();
                huffman::huffman_encode(&long_val, &mut enc_only);
                huffman::huffman_decode(&enc_only, &mut dec, long_val.len()).unwrap();
                assert_eq!(dec, long_val);

                let mut fb = FieldBlock::new();
                let (sp, consumed, fl) = fb.decode_string_with_flags::<7, 0x80>(&wire, 512).unwrap();
                assert_eq!((consumed, sp.as_slice(fb.buffer()), (fl & HUFF_FLAG_CLEAN_VALUE) != 0), (wire.len(), long_val.as_slice(), false));

                // 2-byte raw prefixed string (len >= 127)
                let raw_150 = vec![b'a'; 150];
                let mut raw_wire = Vec::new();
                binary_http::encode_string_prefixed(&raw_150, 7, 0x80, 0, false, &mut raw_wire).unwrap();
                let (sp2, c2, f2) = fb.decode_string_with_flags::<7, 0x80>(&raw_wire, 512).unwrap();
                assert_eq!((c2, sp2.as_slice(fb.buffer()), f2), (raw_wire.len(), raw_150.as_slice(), 0));

                // push_packed_pair_padded with branchless PROV_NEVER_INDEXED
                let mut fb2 = FieldBlock::new();
                let mut src_pad = b"cookiea=1".to_vec();
                src_pad.resize(src_pad.len() + FIELD_BLOCK_INLINE_PAD, 0);
                fb2.push_packed_pair_padded(&src_pad, 0, 9, 6, PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NEVER_INDEXED);
                assert_eq!((fb2.get(0), fb2.is_never_indexed(0)), (Some((b"cookie".as_slice(), b"a=1".as_slice())), true));
            }
        }
    }

    #[test]
    fn security_missing_final_crlf_obscured_headers_and_parsing_audit() {
        let cfg = SecureConfig::new();
        let lax_us = cfg.with_strict_no_underscores(false);

        // 1. Truncated request & response header blocks (missing final \r\n\r\n blank line) must ALWAYS be rejected
        //    across both strict and preparsed validators (with non-empty and empty header lists).
        for raw in [
            b"GET / HTTP/1.1\r\nHost: example.com\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: example.com",
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Extra: 1\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\nX",
            b"GET / HTTP/1.1\r\nHost: example.com  \r\n",
        ] {
            assert_eq!(req(raw, &cfg, 1, false), Err(BareLineEnding), "strict req should reject truncated {raw:?}");
            assert_eq!(req(raw, &cfg, 1, true), Err(BareLineEnding), "preparsed req should reject truncated {raw:?}");
        }
        // Empty-header truncated HTTP/1.0 requests
        for raw in [b"GET / HTTP/1.0\r\n".as_slice(), b"GET / HTTP/1.0"] {
            assert_eq!(req(raw, &cfg, 0, false), Err(BareLineEnding), "strict empty-hdr req should reject {raw:?}");
            assert_eq!(req(raw, &cfg, 0, true), Err(BareLineEnding), "preparsed empty-hdr req should reject {raw:?}");
        }
        // Truncated responses (non-empty and empty headers)
        for (raw, status) in [
            (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n".as_slice(), Some(200)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 4", Some(200)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX", Some(200)),
            (b"HTTP/1.1 204 No Content\r\n", Some(204)),
            (b"HTTP/1.1 204 No Content", Some(204)),
        ] {
            assert_eq!(resp(raw, &cfg, 1, status, false), Err(BareLineEnding), "strict resp should reject truncated {raw:?}");
            assert_eq!(resp(raw, &cfg, 1, status, true), Err(BareLineEnding), "preparsed resp should reject truncated {raw:?}");
        }
        // Complete heads with trailing body bytes immediately after \r\n\r\n remain valid
        assert_eq!(req(b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody", &cfg, 1, false).unwrap().content_length, Some(4));
        assert_eq!(resp(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone", &cfg, 1, Some(200), false).unwrap().content_length, Some(4));
        assert!(resp(b"HTTP/1.1 204 No Content\r\n\r\n", &cfg, 1, Some(204), false).is_ok());

        // 2. Full OBSCURED_SECURITY_HEADERS check even when strict_no_underscores = false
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
            let raw_req = qhdr(obscured);
            assert_eq!(req(&raw_req, &lax_us, 1, false), Err(UnderscoreInHeaderName), "strict req should reject {obscured:?}");
            assert_eq!(req(&raw_req, &lax_us, 1, true), Err(UnderscoreInHeaderName), "preparsed req should reject {obscured:?}");
            assert_eq!(feed(&raw_req, &lax_us, 1, None), Err(UnderscoreInHeaderName), "FramingState should reject {obscured:?}");
            let raw_resp = [b"HTTP/1.1 200 OK\r\n".as_slice(), obscured, b"\r\n"].concat();
            assert_eq!(resp(&raw_resp, &lax_us, 1, Some(200), false), Err(UnderscoreInHeaderName), "strict resp should reject {obscured:?}");
            assert_eq!(resp(&raw_resp, &lax_us, 1, Some(200), true), Err(UnderscoreInHeaderName), "preparsed resp should reject {obscured:?}");
        }
        // Benign custom underscore header still allowed when strict_no_underscores = false
        assert!(req(&qhdr(b"X_Custom_Header: ok\r\n"), &lax_us, 1, false).is_ok());

        // 3a. Secondary audit: parse_content_length leading-zero normalization & duplicate rejection
        assert_eq!(parse_content_length(b"0042"), Some(42));
        assert_eq!(req(&qhdr(b"Content-Length: 0042\r\n"), &cfg, 1, false).unwrap().content_length, Some(42));
        assert_eq!(req(&qhdr(b"Content-Length: 0042\r\nContent-Length: 42\r\n"), &cfg, 1, false), Err(DuplicateContentLength));

        // 3b. Secondary audit: RFC 3986 empty port accepted in Host/authority as None, rejected in CONNECT authority-form
        for (raw, kind, host) in [
            (b"example.com:".as_slice(), uri::HostKind::RegName, b"example.com".as_slice()),
            (b"[::1]:", uri::HostKind::Ipv6, b"[::1]"),
        ] {
            assert!(host_valid(raw));
            let a = uri::parse_authority_bytes(raw).unwrap();
            assert_eq!((a.kind(), a.host_slice(raw), a.port()), (kind, host, None));
            assert_eq!(uri::parse_target_bytes(raw), Err(MalformedRequestTarget));
        }
    }

    #[test]
    fn unified_pipeline_terminating_crlf_and_outbound_obscured_parity() {
        let cfg = SecureConfig::new();
        let lax_us = cfg.with_strict_no_underscores(false);

        // 1. Regression for deferred CRLF flush at the last header (`checked_up_to == hs.len()`):
        //    trailing OWS on an earlier header followed by a security header as the final header
        //    with a MISSING terminating blank `\r\n` must ALWAYS be rejected as `BareLineEnding`.
        let sp = |off, len| Span { off, len };
        let raw_req = b"POST / HTTP/1.1\r\nHost: example.com \r\nContent-Length: 0\r\n";
        let hs_req = [
            Header { name: sp(17, 4), value: sp(23, 11) }, // value excludes trailing space before \r\n
            Header { name: sp(37, 14), value: sp(53, 1) }, // last header is Content-Length, no final \r\n
        ];
        assert_eq!(
            validate_preparsed_request_headers(raw_req, &hs_req, &cfg, Some(sp(5, 1)), 1, Some(sp(0, 4))),
            Err(BareLineEnding)
        );
        assert_eq!(
            validate_request_headers_strict(raw_req, &hs_req, &cfg, Some(sp(5, 1)), 1, Some(sp(0, 4))),
            Err(BareLineEnding)
        );
        let raw_resp = b"HTTP/1.1 200 OK\r\nX-Pad: ok \r\nContent-Length: 0\r\n";
        let hs_resp = [
            Header { name: sp(17, 5), value: sp(24, 2) },
            Header { name: sp(29, 14), value: sp(45, 1) },
        ];
        assert_eq!(validate_preparsed_response_headers(raw_resp, &hs_resp, &cfg, 1, Some(200)), Err(BareLineEnding));
        assert_eq!(validate_response_headers(raw_resp, &hs_resp, &cfg, 1, Some(200)), Err(BareLineEnding));

        // 2. Outbound HTTP/1.1 encoders enforce the exact same full 9-header OBSCURED_SECURITY_HEADERS
        //    single source of truth when `strict_no_underscores == false`.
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
            assert_eq!(
                encode_http1_request_head(b"GET", b"/", &[(b"Host", b"example.com"), (name, val)], &lax_us, &mut sink),
                Err(Http1EncodeError::Security(UnderscoreInHeaderName)),
                "outbound req should reject obscured {name:?}"
            );
            sink.clear();
            assert_eq!(
                encode_http1_response_head(200, &[(name, val)], &lax_us, &mut sink),
                Err(Http1EncodeError::Security(UnderscoreInHeaderName)),
                "outbound resp should reject obscured {name:?}"
            );
        }
    }
);
