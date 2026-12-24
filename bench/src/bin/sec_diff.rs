use std::process::ExitCode;

use bench::diff_oracle::{
    check_strict_and_ntex, record_capped, verify_body_framing_parity, verify_chunked_parity, verify_cond_invariants, verify_h2_invariants, verify_h3_invariants, verify_range_parity, verify_uri_invariants,
    HttpMessageOracle, ParseVerdict, RequestOracle, ResponseOracle,
};
use bench::{items, run_help_only_bin, DiffReport};

use marbhttp_body_secure::{decode_secure_chunked_with_trailers, SecureBodyConfig};
use marbhttp_h2::{validate_h2_request, HeaderBlockScratch, HpackDecoder};
use marbhttp_h3::{parse_h3_frame, validate_h3_request, QpackDecoder, QpackScratch};
use marbhttp_header_secure::{uri::parse_target_bytes, SecureConfig};

const RESP_SAMPLE: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 128\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nX-Request-Id: req-0192837465\r\n\r\n";
const CHUNKED_SAMPLE: &[u8] = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: sha256=abc\r\n\r\n";
const BODY_SAMPLE: &[u8] = b"0123456789abcdef\r\nhello-world-body";
const RANGE_SAMPLE: &[u8] = b"bytes=0-499, 500-999, -200, 9000-";
const COND_SAMPLE: &[u8] = b"Wed, 21 Oct 2015 07:28:00 GMT";
const URI_SAMPLE: &[u8] = b"https://api.example.com:8443/v1/items?a=1&b=2";
const H2_SAMPLE: &[u8] = b"\x00\x00\x06\x01\x04\x00\x00\x00\x01\x82\x87\x84\x85\x88\x90";
const H3_SAMPLE: &[u8] = b"\x01\x06\x00\x00\xd1\xd7\xc1\x5f";

items! {
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)] struct SecDiffReport { totals: [usize; 11], fails: [usize; 16] }
    impl DiffReport for SecDiffReport { fn has_failures(&self) -> bool { self.fails.iter().any(|&c| c > 0) } }
    fn sweep_msg<M: HttpMessageOracle>(sample: &[u8], hand: &[(&[u8], bool)], valid: &[&[u8]], r: &mut SecDiffReport) -> (usize, usize, usize, usize) {
        let (mut tm, mut cm) = (0, 0);
        let check_frame = |buf: &[u8], ctx: &str, fail: &mut usize| {
            if let Err(e) = M::verify_framing_parity(buf) { record_capped(fail, 5, || format!("{}-FRAMING-{ctx} {e}", M::TAG)); }
        };
        let check_sec_bounds = |buf: &[u8], info: Option<(usize, usize, usize, u16)>, ctx: &str, fail: &mut usize| {
            if let Some((c, hc, oc, _)) = info {
                if c > buf.len() || hc > 64 || oc > 64 {
                    record_capped(fail, 5, || format!("SECURE-{}-OOB {ctx} len={} c={c} hc={hc} oc={oc}", M::TAG, buf.len()));
                }
                if M::parse_span(buf).is_err() {
                    record_capped(fail, 5, || format!("SECURE-{}-MONOTONIC {ctx} secure accepted but normal rejected", M::TAG));
                }
            }
        };
        for len in 0..=sample.len() {
            let buf = &sample[..len];
            check_strict_and_ntex::<M>(buf, &format!("TRUNC trunc={len}"), 5, &mut tm, &mut r.fails[2]);
            assert!((M::parse_span(buf).is_ok_and(|s| s.consumed <= len && s.headers.len() <= 64) || M::parse_span(buf).is_err()) && M::lazy_consumed(buf).is_none_or(|n| n <= len));
            check_sec_bounds(buf, M::parse_secure_info(buf), &format!("trunc={len}"), &mut r.fails[6]);
            check_frame(buf, &format!("TRUNC {len}"), &mut r.fails[13]);
        }
        for (i, &(buf, expect_secure_accept)) in hand.iter().enumerate() {
            check_strict_and_ntex::<M>(buf, &format!("CASE {i}"), usize::MAX, &mut cm, &mut r.fails[2]);
            let sec_info = M::parse_secure_info(buf);
            check_sec_bounds(buf, sec_info, &format!("CASE {i}"), &mut r.fails[6]);
            if sec_info.is_some() != expect_secure_accept {
                record_capped(&mut r.fails[6], usize::MAX, || format!("SECURE-{}-VERDICT CASE {i} expected_accept={expect_secure_accept} got={sec_info:?}", M::TAG));
            }
            if let Err(e) = M::verify_resume(buf, i) { record_capped(&mut r.fails[8], usize::MAX, || format!("{}-CASE-RESUME-DIFF {i} {e}", M::TAG)); }
            check_frame(buf, &format!("CASE {i}"), &mut r.fails[13]);
        }
        for (i, &buf) in valid.iter().enumerate() {
            match (M::parse_span(buf), M::parse_strict(buf)) {
                (Ok(s), ParseVerdict::Complete(st)) if s == st => if let Err(e) = M::verify_lazy(buf, &s) { record_capped(&mut r.fails[7], usize::MAX, || format!("FAST-VS-LAZY-DIFF {i} {e}")); },
                (a, b) => record_capped(&mut r.fails[5], usize::MAX, || format!("FAST-VS-STRICT-{}-DIFF {i} fast={a:?} strict={b:?}", M::TAG)),
            }
            let sec_info = M::parse_secure_info(buf);
            check_sec_bounds(buf, sec_info, &format!("VALID {i}"), &mut r.fails[6]);
            if sec_info.is_none() {
                record_capped(&mut r.fails[6], usize::MAX, || format!("SECURE-{}-VALID-REJECT {i}", M::TAG));
            }
            if let Err(e) = M::verify_resume(buf, i) { record_capped(&mut r.fails[8], usize::MAX, || format!("FAST-{}-RESUME-DIFF {i} {e}", M::TAG)); }
            check_frame(buf, &format!("VALID {i}"), &mut r.fails[13]);
        }
        (sample.len() + 1, tm, hand.len(), cm)
    }
    fn sweep_oracle(sample: &[u8], cases: &[&[u8]], tag: &str, f: fn(&[u8]) -> Result<(), String>, fail: &mut usize) -> usize {
        (0..=sample.len()).for_each(|len| if let Err(e) = f(&sample[..len]) { record_capped(fail, 5, || format!("{tag}-TRUNC len={len} {e}")); });
        cases.iter().enumerate().for_each(|(i, c)| if let Err(e) = f(c) { record_capped(fail, usize::MAX, || format!("{tag}-CASE {i} {e}")); });
        sample.len() + 1
    }
    fn run_sec_diff() -> SecDiffReport {
        let req_c: Vec<(&[u8], bool)> = [
            // Baseline + PortSwigger CL.TE / TE.CL / TE.TE obfuscation
            (&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], true),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -5\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 5\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 05\r\n\r\n", true),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \x0bchunked\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\t: chunked\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\x0b: chunked\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\x0c: chunked\r\n\r\n", false),
            // HTTP Garden / http-desync-guardian / T-Reqs / HDiff obs-fold, bare CR/LF, NUL, whitespace/version confusion
            (b"GET / HTTP/1.1\r\nHost: a\r\n Content-Length: 5\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\n\tContent-Length: 5\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHo\x00st: a\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n", false),
            (b"GET / HTTP/1.1\rX: y\r\n\r\n", false),
            (b"GET / HTTP/1.1\nHost: a\n\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\n\r\nEXTRA", true),
            (b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n", true),
            (b"FOO / HTTP/1.1\r\nHost: a\r\n\r\n", false),
            (b"GET  / HTTP/1.1\r\nHost: a\r\n\r\n", false),
            (b"GET / HTTP/1.1 \r\nHost: a\r\n\r\n", false),
            (b"GET\t/\tHTTP/1.1\r\nHost: a\r\n\r\n", false),
            (b"GET / HTTP/1.9\r\nHost: a\r\n\r\n", false),
            (b"GET / HTTP/2.0\r\nHost: a\r\n\r\n", false),
            (b"GET /a b HTTP/1.1\r\nHost: a\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nX: \xff\xfe\r\n\r\n", true),
            // h2csmuggler hop-by-hop Connection / Upgrade: h2c / HTTP2-Settings
            (b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n", true),
            (b"GET /admin HTTP/1.1\r\nHost: a\r\nConnection: close, X-Forwarded-For, Upgrade\r\nUpgrade: h2c\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n", true),
            // Mecone / Gudifu / Prism / HDHUNTER / Narcissus / PulseParse / HTTPWookiee / smugglex / Smuggler
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: cow\r\nTransfer-Encoding: chunked\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \"chunked\"\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer_Encoding: chunked\r\nContent-Length: 5\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5 \r\n\r\n", true),
            (b"GET / HTTP/1.1\r\nHost: a\r\nX-Inject: 1\rX-Inject2: 2\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nX-Ctl: \x7f\r\n\r\n", false),
            (b"GET / HTTP/0.9\r\nHost: a\r\n\r\n", false),
            (b"GET / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false),
        ]
        .to_vec();
        let resp_c: Vec<(&[u8], bool)> = [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..], true),
            (b"HTTP/1.1 204 No Content\r\n\r\n", true),
            (b"HTTP/1.0 200 OK\r\nServer: a\r\n\r\n", true),
            (b"HTTP/1.1 200 \r\nX: 1\r\n\r\n", true),
            (b"HTTP/1.1 200\r\nX: 1\r\n\r\n", true),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nBad Name: v\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\nX: 1\r\n 2\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\nX: 1\n\n", false),
            (b"HTTP/1.1 200 OK\r\nX: \xff\xfe\r\n\r\n", true),
            (b"HTTP/1.1 999 Custom\r\nX: 1\r\n\r\nEXTRA", false),
            (b"HTTP/1.1 20a OK\r\nX: 1\r\n\r\n", false),
            (b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n", true),
        ]
        .to_vec();
        let chk_c: Vec<(&[u8], bool)> = [
            (&b"0\r\n\r\n"[..], true),
            (b"0\r\nContent-Length: 5\r\n\r\n", false),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", false),
            (b"0\r\nHost: evil.com\r\n\r\n", false),
            (b"0\r\nX_Under: 1\r\n\r\n", false),
            (b"5\nhello\n0\n\n", false),
            (b"ffffffffffffffff\r\n", false),
            (b"10000000000000000\r\n", false),
            (b"+5\r\nhello\r\n0\r\n\r\n", false),
            (b"-5\r\nhello\r\n0\r\n\r\n", false),
            (b"0x5\r\nhello\r\n0\r\n\r\n", false),
            (b" 5\r\nhello\r\n0\r\n\r\n", false),
            (b"5;ext=\"a\rb\"\r\nhello\r\n0\r\n\r\n", false),
            (b"5;ext=1\r\nhello\r\n0\r\n\r\nPIPELINED", true),
            (b"0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: evil\r\n\r\n", true),
        ]
        .to_vec();
        let body_c: &[&[u8]] = &[b"", b"a", b"\x00\x01\r\n\xff", b"0123456789abcdef0123456789abcdef0123456789abcdef"];
        let rng_c: Vec<&[u8]> = b"bytes=0-0|bytes=-0|bytes=10-5|bytes=18446744073709551615-|bytes=18446744073709551616-0|bytes=,|items=0-1|bytes=0-1, 2-3, -4|bytes=0-9, 5-15, 10-20|bytes 0-499/1234|bytes */1234|\"etag\"".split(|&b| b == b'|').collect();
        let cond_c: Vec<&[u8]> = b"Wed, 21 Oct 2015 07:28:00 GMT|Sunday, 06-Nov-94 08:49:37 GMT|Sun Nov  6 08:49:37 1994|Thu, 29 Feb 2024 23:59:60 GMT|Thu, 29 Feb 2023 00:00:00 GMT|\"v1\"|W/\"v1\"|\"a\", W/\"b\"|*|public, max-age=3600, stale-while-revalidate=60|no-cache, no-store, immutable, must-revalidate|max-age=\"bad\"".split(|&b| b == b'|').collect();
        let uri_c: Vec<(&[u8], bool)> = [
            (&b"/"[..], true),
            (b"*", true),
            (b"/a/b?k=v&x=&=y", true),
            (b"/a/b/../c?k=%2F", true),
            (b"http://[::1]:8080/x", true),
            (b"http://evil.com\\@good.com/", false),
            (b"http://a@b@c.com/", false),
            (b"example.com:443", true),
            (b"example.com:080", true),
            (b"example.com:65536", false),
            (b"bad host", false),
            (b"/bad\x00path", false),
            (b"/bad\r\npath", false),
            // Grammar-Aware Differential Fuzzing of URL Parsers
            (b"http://user:pass@[::1]:80/a%2fb?q=1#frag", false),
            (b"http://example.com:0000000000000000080/", false),
            (b"http://example.com\\path", false),
            (b"http://\t.example.com/", false),
            (b"//relative.example.com/path", false),
            // SIMD/SWAR fast-path parity vectors (>= 16B / >= 32B)
            (b"/v1/items/42?sort=desc&limit=50", true),
            (b"http://[2001:db8::1]:8080/health?check=full", true),
            (b"/v1/items/0123456789abcdef0123456789?bad=%2g", false),
            (b"/v1/items/0123456789abcdef0123456789\x00tail", false),
        ]
        .to_vec();
        let h2_c: &[&[u8]] = &[
            b"",
            b"\x00\x00\x00\x04\x01\x00\x00\x00\x00",
            b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x80",
            b"\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678",
            b"\xff\xff\xff\x00\x00\x00\x00\x00\x01",
            b"\x00\x00\x07\x10\x00\x00\x00\x00\x00\x00\x00\x00\x01u=1",
            // Stateful multi-frame H2 sequences: HEADERS + DATA, SETTINGS + PING
            b"\x00\x00\x03\x01\x04\x00\x00\x00\x01\x82\x87\x84\x00\x00\x05\x00\x01\x00\x00\x00\x01hello",
            b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678",
            // FRAMESHIFTER / PortSwigger H2.CL, H2.TE, CRLF injection, padded/continuation/HPACK smuggling
            b"\x00\x00\x02\x00\x08\x00\x00\x00\x01\x02\x00",
            b"\x00\x00\x01\x01\x00\x00\x00\x00\x01\x82",
            b"\x00\x00\x01\x09\x04\x00\x00\x00\x01\x87",
            b"\x82\x87\x84\x00\x11transfer-encoding\x07chunked",
            b"\x82\x87\x84\x00\x0econtent-length\x015\x00\x0econtent-length\x019",
            b"\x82\x87\x84\x00\x03x-a\x0bv\r\nX-Smug: 1",
            b"\x82\x87\x84\x00\x01a\x01b",
            b"\x88\x5f\x10application/json",
            b"\x3f\xe1\x1f\x40\x07x-trace\x05dyn-1\xbe",
            b"\x80",
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            // http2smugl / http2fuzz: uppercase header name, pseudo-header after regular, connection header
            b"\x82\x87\x84\x00\x04Host\x0bexample.com",
            b"\x82\x87\x84\x00\x0ax-reg-head\x011\x86",
            b"\x82\x87\x84\x00\x0aconnection\x05close",
        ];
        let h2_smug_reject: &[&[u8]] = &[
            b"\x82\x87\x84\x00\x11transfer-encoding\x07chunked",
            b"\x82\x87\x84\x00\x0econtent-length\x015\x00\x0econtent-length\x019",
            b"\x82\x87\x84\x00\x03x-a\x0bv\r\nX-Smug: 1",
            b"\x82\x87\x84\x00\x04Host\x0bexample.com",
            b"\x82\x87\x84\x00\x0ax-reg-head\x011\x86",
            b"\x82\x87\x84\x00\x0aconnection\x05close",
        ];
        let h3_c: &[&[u8]] = &[
            b"",
            b"\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\x00\x00",
            // Stateful multi-frame H3 sequences: HEADERS + DATA, SETTINGS + GOAWAY
            b"\x01\x05\x00\x00\xd1\xd7\xc1\x00\x05hello",
            b"\x04\x00\x07\x01\x04",
            // QuicDrawH3 / QUIC-Fuzz: reserved H2 frame types on H3, non-minimal varints, QPACK desync/CRLF
            b"\x02\x00",
            b"\x06\x00",
            b"\x08\x00",
            b"\x09\x00",
            b"\x40\x00",
            b"\x80\x00\x00\x3f",
            b"\x04\x02\x06\x40\x40",
            b"\x07\x01\x04",
            b"\x21\x04test",
            b"\x80\x0f\x07\x00\x04\x00u=0",
            b"\x00hello-dgram",
            b"\x00\x00\xd1\xd7\xc1",
            b"\x00\x00\xd1\xd7\xc1\x23x-a\x0bv\r\nX-Smug: 1",
            b"\x00\x00\xd9\x5f\x04json",
            b"\x3f\xe1\x1f\xc0\x07api.com\x47x-qpack\x05dyn-1",
            b"\x02\x00\x80\x81",
            b"\xc1\x00\x00\x00\x01\x08\x01\x02\x03\x04\x05\x06\x07\x08\x04\xaa\xbb\xcc\xdd\x00\x40\x40",
        ];
        let h3_reserved_frames: &[&[u8]] = &[b"\x02\x00", b"\x06\x00", b"\x08\x00", b"\x09\x00"];
        let h3_smug_qpack: &[&[u8]] = &[b"\x00\x00\xd1\xd7\xc1\x23x-a\x0bv\r\nX-Smug: 1"];
        let (h, mut r) = (bench::REQ_B430, SecDiffReport::default());
        (r.totals[0], r.fails[0], r.totals[3], r.fails[3]) = sweep_msg::<RequestOracle>(h, &req_c, &[h, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n"], &mut r);
        println!("strict-req-truncations total={} mismatches={}\nreq-hand-cases mismatches={}/{}", r.totals[0], r.fails[0], r.fails[3], r.totals[3]);
        (r.totals[1], r.fails[1], r.totals[4], r.fails[4]) = sweep_msg::<ResponseOracle>(RESP_SAMPLE, &resp_c, &[RESP_SAMPLE, b"HTTP/1.1 204 No Content\r\n\r\n", b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"], &mut r);
        println!("strict-resp-truncations total={} mismatches={}\nresp-hand-cases mismatches={}/{}", r.totals[1], r.fails[1], r.fails[4], r.totals[4]);
        let chk_raw: Vec<&[u8]> = chk_c.iter().map(|&(b, _)| b).collect();
        let uri_raw: Vec<&[u8]> = uri_c.iter().map(|&(b, _)| b).collect();
        r.totals[2] = sweep_oracle(CHUNKED_SAMPLE, &chk_raw, "CHUNKED", verify_chunked_parity, &mut r.fails[9]);
        for (i, &(buf, exp)) in chk_c.iter().enumerate() {
            let ok = decode_secure_chunked_with_trailers(buf, &SecureBodyConfig::default(), |_| {}).is_ok();
            if ok != exp { record_capped(&mut r.fails[9], usize::MAX, || format!("SECURE-CHUNKED-VERDICT CASE {i} expected={exp} got={ok}")); }
        }
        r.totals[5] = sweep_oracle(RANGE_SAMPLE, &rng_c, "RANGE", verify_range_parity, &mut r.fails[10]);
        r.totals[6] = sweep_oracle(H2_SAMPLE, h2_c, "H2", verify_h2_invariants, &mut r.fails[11]);
        let sec_cfg = SecureConfig::new();
        for (i, &blk) in h2_smug_reject.iter().enumerate() {
            let (mut dec, mut sc) = (HpackDecoder::default(), HeaderBlockScratch::new());
            if dec.decode_into(blk, &mut sc, 65_536).is_ok() && validate_h2_request(&sc, &sec_cfg).is_ok() {
                record_capped(&mut r.fails[11], usize::MAX, || format!("H2-SMUG-ACCEPTED CASE {i}"));
            }
        }
        r.totals[7] = sweep_oracle(H3_SAMPLE, h3_c, "H3", verify_h3_invariants, &mut r.fails[12]);
        for (i, &raw) in h3_reserved_frames.iter().enumerate() {
            if parse_h3_frame(raw, 65_536).is_ok() { record_capped(&mut r.fails[12], usize::MAX, || format!("H3-RESERVED-FRAME-ACCEPTED CASE {i}")); }
        }
        for (i, &blk) in h3_smug_qpack.iter().enumerate() {
            let (mut dec, mut sc) = (QpackDecoder::new(4096, 0), QpackScratch::new());
            if dec.decode_field_section(blk, &mut sc, 65_536).is_ok() && validate_h3_request(&sc, &sec_cfg).is_ok() {
                record_capped(&mut r.fails[12], usize::MAX, || format!("H3-SMUG-QPACK-ACCEPTED CASE {i}"));
            }
        }
        r.totals[8] = sweep_oracle(BODY_SAMPLE, body_c, "BODY-FRAME", verify_body_framing_parity, &mut r.fails[13]);
        r.totals[9] = sweep_oracle(COND_SAMPLE, &cond_c, "COND", verify_cond_invariants, &mut r.fails[14]);
        r.totals[10] = sweep_oracle(URI_SAMPLE, &uri_raw, "URI", verify_uri_invariants, &mut r.fails[15]);
        for (i, &(buf, exp)) in uri_c.iter().enumerate() {
            let ok = parse_target_bytes(buf).is_ok();
            if ok != exp { record_capped(&mut r.fails[15], usize::MAX, || format!("SECURE-URI-VERDICT CASE {i} expected={exp} got={ok}")); }
        }
        println!("chunked={} range={} h2={} h3={} body={} cond={} uri={} fails={:?}", r.totals[2], r.totals[5], r.totals[6], r.totals[7], r.totals[8], r.totals[9], r.totals[10], r.fails);
        r
    }
    fn main() -> ExitCode { run_help_only_bin("sec_diff", run_sec_diff) }
}

#[cfg(test)]
mod tests {
    use super::*;
    items! {
        #[test] fn sec_diff_suite_and_report_flags() {
            let r = run_sec_diff();
            assert_eq!(r.totals, [bench::REQ_B430.len() + 1, RESP_SAMPLE.len() + 1, CHUNKED_SAMPLE.len() + 1, 45, 16, RANGE_SAMPLE.len() + 1, H2_SAMPLE.len() + 1, H3_SAMPLE.len() + 1, BODY_SAMPLE.len() + 1, COND_SAMPLE.len() + 1, URI_SAMPLE.len() + 1]);
            assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
            let clean = SecDiffReport { totals: [431, 200, 50, 18, 12, 34, 16, 9, 35, 30, 46], fails: [0; 16] };
            assert!(!clean.has_failures() && clean.exit_code() == ExitCode::SUCCESS);
            (0..16).for_each(|i| { let mut f = clean; f.fails[i] = 1; assert!(f.has_failures() && f.exit_code() == ExitCode::FAILURE); });
            assert_eq!((bench::parse_help_only(["--help"]).unwrap(), bench::parse_help_only(["-h"]).unwrap(), bench::parse_help_only::<[&str; 0], _>([]).unwrap()), (true, true, false));
            assert!(bench::parse_help_only(["--unknown"]).is_err());
        }
    }
}
