use bench::{
    diff_oracle::{
        all_oracle_seeds, record_capped, run_http_message_oracle_raw, verify_chunked_parity_verdict, verify_combinator_request_if_applicable, verify_combinator_response_if_applicable, verify_static_protocol_invariants,
        verify_uri_invariants_verdict, HttpMessageOracle, HttpOracleFailure, RequestOracle, ResponseOracle, MODE_BODY, MODE_COND, MODE_H2, MODE_H3, MODE_HMAP, MODE_RANGE, ORACLE_MODES,
    },
    run_help_only_bin, DiffReport, SHARED_REJECT_CHUNKED, SHARED_REJECT_H1_REQUESTS,
};
use marbhttp_h2::{validate_h2_request, HeaderBlockScratch, HpackDecoder};
use marbhttp_h3::{parse_h3_frame, validate_h3_request, QpackDecoder, QpackScratch};
use marbhttp_header_secure::SecureConfig;
use std::process::ExitCode;

const RESP_SAMPLE: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Date: Tue, 22 Dec 2026 16:00:00 GMT\r\n",
    "Server: marbhttp/0.1\r\n",
    "Content-Type: application/json; charset=utf-8\r\n",
    "Content-Length: 128\r\n",
    "Connection: keep-alive\r\n",
    "Cache-Control: no-store\r\n",
    "X-Request-Id: req-0192837465\r\n\r\n"
)
.as_bytes();
const CHUNKED_SAMPLE: &[u8] = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: sha256=abc\r\n\r\n";
const BODY_SAMPLE: &[u8] = b"0123456789abcdef\r\nhello-world-body";
const RANGE_SAMPLE: &[u8] = b"bytes=0-499, 500-999, -200, 9000-";
const COND_SAMPLE: &[u8] = b"Wed, 21 Oct 2015 07:28:00 GMT";
const URI_SAMPLE: &[u8] = b"https://api.example.com:8443/v1/items?a=1&b=2";
const H2_SAMPLE: &[u8] = b"\x00\x00\x06\x01\x04\x00\x00\x00\x01\x82\x87\x84\x85\x88\x90";
const H3_SAMPLE: &[u8] = b"\x01\x06\x00\x00\xd1\xd7\xc1\x5f";
const HMAP_SAMPLE: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\nX-A: 2\r\n\r\n";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SecDiffReport {
    totals: [usize; 12],
    fails: [usize; 17],
}

impl DiffReport for SecDiffReport {
    fn has_failures(&self) -> bool {
        self.fails.iter().any(|&c| c > 0)
    }
}

fn sweep_msg<M: HttpMessageOracle>(sample: &[u8], hand: &[(&[u8], bool)], valid: &[&[u8]], trunc_stride: usize, r: &mut SecDiffReport) -> (usize, usize, usize, usize) {
    let (mut tm, mut cm, mut trunc_n) = (0, 0, 0);
    let record_fail = |kind: HttpOracleFailure, msg: String, ctx_tag: &str, ctx_idx: usize, cap: usize, strict_m: &mut usize, r: &mut SecDiffReport| {
        let slot = match kind {
            HttpOracleFailure::Strict => {
                record_capped(strict_m, cap, || format!("{ctx_tag}{ctx_idx} {msg}"));
                return;
            }
            HttpOracleFailure::Ntex => 2,
            HttpOracleFailure::Span => 5,
            HttpOracleFailure::PrefixOob | HttpOracleFailure::SecureMonotonic => 6,
            HttpOracleFailure::Lazy => 7,
            HttpOracleFailure::Resume => 8,
            HttpOracleFailure::Framing => 13,
        };
        record_capped(&mut r.fails[slot], cap, || format!("{ctx_tag}{ctx_idx} {msg}"));
    };
    for len in (0..sample.len()).step_by(trunc_stride).chain(std::iter::once(sample.len())) {
        trunc_n += 1;
        let (_, sp, sec_ok) = run_http_message_oracle_raw::<M>(&sample[..len], None, false, |k, m| record_fail(k, m, "TRUNC trunc=", len, 5, &mut tm, r));
        if len == sample.len() {
            if sp.is_none() {
                record_capped(&mut r.fails[5], usize::MAX, || format!("FAST-VS-STRICT-{}-DIFF sample valid case rejected", M::TAG));
            }
            if !sec_ok {
                record_capped(&mut r.fails[6], usize::MAX, || format!("SECURE-{}-VALID-REJECT sample", M::TAG));
            }
        }
    }
    for (i, &(buf, exp)) in hand.iter().enumerate() {
        let (_, sp, sec_ok) = run_http_message_oracle_raw::<M>(buf, Some(i), false, |k, m| record_fail(k, m, "CASE ", i, usize::MAX, &mut cm, r));
        if sec_ok != exp {
            record_capped(&mut r.fails[6], usize::MAX, || format!("SECURE-{}-VERDICT CASE {i} expected_accept={exp} got={sec_ok}", M::TAG));
        }
        if exp && sp.is_none() {
            record_capped(&mut r.fails[5], usize::MAX, || format!("FAST-VS-STRICT-{}-DIFF CASE {i} valid case rejected", M::TAG));
        }
    }
    for (i, &buf) in valid.iter().enumerate() {
        let mut strict_fail = 0usize;
        let (_, sp, sec_ok) = run_http_message_oracle_raw::<M>(buf, Some(i), false, |k, m| record_fail(k, m, "VALID ", i, usize::MAX, &mut strict_fail, r));
        r.fails[5] += strict_fail;
        if sp.is_none() {
            record_capped(&mut r.fails[5], usize::MAX, || format!("FAST-VS-STRICT-{}-DIFF {i} valid case rejected", M::TAG));
        }
        if !sec_ok {
            record_capped(&mut r.fails[6], usize::MAX, || format!("SECURE-{}-VALID-REJECT {i}", M::TAG));
        }
        if !M::IS_RESPONSE {
            let mut mreq = marbhttp_header::span::Request::default();
            if marbhttp_header::span::parse_request(buf, &mut mreq).is_ok()
                && let Err(e) = verify_combinator_request_if_applicable(buf, Some(&mreq))
            {
                record_capped(&mut r.fails[5], usize::MAX, || format!("COMBINATOR-DIFF VALID {i}: {e}"));
            }
        } else {
            let mut mresp = marbhttp_header::span::Response::default();
            if marbhttp_header::span::parse_response(buf, &mut mresp).is_ok()
                && let Err(e) = verify_combinator_response_if_applicable(buf, Some(&mresp))
            {
                record_capped(&mut r.fails[5], usize::MAX, || format!("COMBINATOR-DIFF RESP VALID {i}: {e}"));
            }
        }
    }
    (trunc_n, tm, hand.len(), cm)
}

fn sweep_truncs<T>(sample: &[u8], trunc_stride: usize, tag: &str, f: fn(&[u8]) -> Result<T, String>, fail: &mut usize) -> usize {
    let mut trunc_n = 0;
    for len in (0..sample.len()).step_by(trunc_stride).chain(std::iter::once(sample.len())) {
        trunc_n += 1;
        if let Err(e) = f(&sample[..len]) {
            record_capped(fail, 5, || format!("{tag}-TRUNC len={len} {e}"));
        }
    }
    trunc_n
}

fn sweep_oracle(sample: &[u8], cases: &[&[u8]], trunc_stride: usize, tag: &str, f: fn(&[u8]) -> Result<(), String>, fail: &mut usize) -> usize {
    let trunc_n = sweep_truncs(sample, trunc_stride, tag, f, fail);
    for (i, c) in cases.iter().enumerate() {
        if let Err(e) = f(c) {
            record_capped(fail, usize::MAX, || format!("{tag}-CASE {i} {e}"));
        }
    }
    trunc_n
}

fn sweep_verdict(sample: &[u8], cases: &[(&[u8], bool)], trunc_stride: usize, (tag, vtag): (&str, &str), f: fn(&[u8]) -> Result<bool, String>, fail: &mut usize) -> usize {
    let trunc_n = sweep_truncs(sample, trunc_stride, tag, f, fail);
    for (i, &(buf, exp)) in cases.iter().enumerate() {
        match f(buf) {
            Ok(ok) if ok != exp => record_capped(fail, usize::MAX, || format!("{vtag} CASE {i} expected={exp} got={ok}")),
            Ok(_) => {}
            Err(e) => record_capped(fail, usize::MAX, || format!("{tag}-CASE {i} {e}")),
        }
    }
    trunc_n
}

fn run_sec_diff() -> SecDiffReport {
    run_sec_diff_with_stride(1)
}

fn run_sec_diff_with_stride(trunc_stride: usize) -> SecDiffReport {
    let trunc_stride = trunc_stride.max(1);
    let mut req_c: Vec<(&[u8], bool)> = SHARED_REJECT_H1_REQUESTS.iter().map(|&(_, b)| (b, false)).collect();
    req_c.extend_from_slice(&[
        (b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", true),
        (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 5\r\n\r\n", false),
        (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 05\r\n\r\n", true),
        (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n", false),
        (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity\r\n\r\n", false),
        (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \x0bchunked\r\n\r\n", false),
        (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\x0b: chunked\r\n\r\n", false),
        (b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\x0c: chunked\r\n\r\n", false),
        (b"GET / HTTP/1.1\r\nHost: a\r\n\tContent-Length: 5\r\n\r\n", false),
        (b"GET / HTTP/1.1\rX: y\r\n\r\n", false),
        (b"GET / HTTP/1.1\r\nHost: a\r\n\r\nEXTRA", true),
        (b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n", true),
        (b"FOO / HTTP/1.1\r\nHost: a\r\n\r\n", false),
        (b"GET  / HTTP/1.1\r\nHost: a\r\n\r\n", false),
        (b"GET / HTTP/1.1 \r\nHost: a\r\n\r\n", false),
        (b"GET\t/\tHTTP/1.1\r\nHost: a\r\n\r\n", false),
        (b"GET / HTTP/1.9\r\nHost: a\r\n\r\n", false),
        (b"GET / HTTP/2.0\r\nHost: a\r\n\r\n", false),
        (b"GET /a b HTTP/1.1\r\nHost: a\r\n\r\n", false),
        (b"GET / HTTP/1.1\r\nHost: a\r\nX: \xff\xfe\r\n\r\n", true),
        (b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n", true),
        (b"GET /admin HTTP/1.1\r\nHost: a\r\nConnection: close, X-Forwarded-For, Upgrade\r\nUpgrade: h2c\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n", true),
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
    ]);
    let resp_c: &[(&[u8], bool)] = &[
        (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true),
        (b"HTTP/1.1 204 No Content\r\n\r\n", true),
        (b"HTTP/1.0 200 OK\r\nServer: a\r\n\r\n", true),
        (b"HTTP/1.1 200 \r\nX: 1\r\n\r\n", true),
        (b"HTTP/1.1 200\r\nX: 1\r\n\r\n", false),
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
    ];
    let mut chk_c: Vec<(&[u8], bool)> = SHARED_REJECT_CHUNKED.iter().map(|&(_, b)| (b, false)).collect();
    chk_c.extend_from_slice(&[
        (b"0\r\n\r\n", true),
        (b"0\r\nX_Under: 1\r\n\r\n", false),
        (b"-5\r\nhello\r\n0\r\n\r\n", false),
        (b"0x5\r\nhello\r\n0\r\n\r\n", false),
        (b" 5\r\nhello\r\n0\r\n\r\n", false),
        (b"5;ext=\"a\rb\"\r\nhello\r\n0\r\n\r\n", false),
        (b"5;ext=1\r\nhello\r\n0\r\n\r\nPIPELINED", true),
        (b"0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: evil\r\n\r\n", true),
    ]);
    let seeds = all_oracle_seeds();
    let uri_c: &[(&[u8], bool)] = &[
        (b"/", true),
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
        (b"http://user:pass@[::1]:80/a%2fb?q=1#frag", false),
        (b"http://example.com:0000000000000000080/", false),
        (b"http://example.com\\path", false),
        (b"http://\t.example.com/", false),
        (b"//relative.example.com/path", false),
        (b"/v1/items/42?sort=desc&limit=50", true),
        (b"http://[2001:db8::1]:8080/health?check=full", true),
        (b"/v1/items/0123456789abcdef0123456789?bad=%2g", false),
        (b"/v1/items/0123456789abcdef0123456789\x00tail", false),
    ];
    let h2_smug: &[&[u8]] = &[
        b"\x82\x87\x84\x00\x11transfer-encoding\x07chunked",
        b"\x82\x87\x84\x00\x0econtent-length\x015\x00\x0econtent-length\x019",
        b"\x82\x87\x84\x00\x03x-a\x0bv\r\nX-Smug: 1",
        b"\x82\x87\x84\x00\x04Host\x0bexample.com",
        b"\x82\x87\x84\x00\x0ax-reg-head\x011\x86",
        b"\x82\x87\x84\x00\x0aconnection\x05close",
    ];
    let (h3_res, h3_smug): (&[&[u8]], &[&[u8]]) = (&[b"\x02\x00", b"\x06\x00", b"\x08\x00", b"\x09\x00"], &[b"\x00\x00\xd1\xd7\xc1\x23x-a\x0bv\r\nX-Smug: 1"]);
    let h3_push_wt: &[&[u8]] = &[b"\x0d\x01\x02", b"\x03\x01\x01", b"\x05\x06\x00\x00\x00\xd1\xd7\xc1", b"\x01\x00", b"\x54\x00", b"\x41\x00", b"\xb8\xae\x00", b"\x68\x43\x04\x00\x00\x00\x00"];
    let mut h3_c: Vec<&[u8]> = seeds[MODE_H3].to_vec();
    h3_c.extend_from_slice(h3_push_wt);
    let (h, mut r, sec_cfg) = (bench::REQ_B430, SecDiffReport::default(), SecureConfig::new());
    if let Err(e) = verify_static_protocol_invariants() {
        record_capped(&mut r.fails[12], usize::MAX, || format!("STATIC-PROTO {e}"));
    }
    (r.totals[0], r.fails[0], r.totals[3], r.fails[3]) = sweep_msg::<RequestOracle>(h, &req_c, &[b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n"], trunc_stride, &mut r);
    (r.totals[1], r.fails[1], r.totals[4], r.fails[4]) = sweep_msg::<ResponseOracle>(RESP_SAMPLE, resp_c, &[b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"], trunc_stride, &mut r);
    println!(
        "strict-req-truncations total={} mismatches={}\nreq-hand-cases mismatches={}/{}\nstrict-resp-truncations total={} mismatches={}\nresp-hand-cases mismatches={}/{}",
        r.totals[0], r.fails[0], r.fails[3], r.totals[3], r.totals[1], r.fails[1], r.fails[4], r.totals[4]
    );
    r.totals[2] = sweep_verdict(CHUNKED_SAMPLE, &chk_c, trunc_stride, ("CHUNKED", "SECURE-CHUNKED-VERDICT"), verify_chunked_parity_verdict, &mut r.fails[9]);
    r.totals[10] = sweep_verdict(URI_SAMPLE, uri_c, trunc_stride, ("URI", "SECURE-URI-VERDICT"), verify_uri_invariants_verdict, &mut r.fails[15]);
    for (ti, fi, mode_idx, sample, cases, tag) in [
        (5usize, 10usize, MODE_RANGE, RANGE_SAMPLE, seeds[MODE_RANGE], "RANGE"),
        (6, 11, MODE_H2, H2_SAMPLE, seeds[MODE_H2], "H2"),
        (7, 12, MODE_H3, H3_SAMPLE, &h3_c[..], "H3"),
        (8, 13, MODE_BODY, BODY_SAMPLE, seeds[MODE_BODY], "BODY-FRAME"),
        (9, 14, MODE_COND, COND_SAMPLE, seeds[MODE_COND], "COND"),
        (11, 16, MODE_HMAP, HMAP_SAMPLE, seeds[MODE_HMAP], "HMAP"),
    ] {
        r.totals[ti] = sweep_oracle(sample, cases, trunc_stride, tag, ORACLE_MODES[mode_idx].verify, &mut r.fails[fi]);
    }
    let mut fail_if = |idx: usize, cond: bool, msg: &str| {
        if cond {
            record_capped(&mut r.fails[idx], usize::MAX, || msg.to_string());
        }
    };
    let (mut h2d, mut h2s, mut h3d, mut h3s) = (HpackDecoder::default(), HeaderBlockScratch::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
    let poison_hdrs: &[(&[u8], &[u8])] = &[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"a.example"), (b"x-poison", b"ok\r\nX-Smug: 1")];
    for (i, &blk) in h2_smug.iter().enumerate() {
        fail_if(11, h2d.decode_into(blk, &mut h2s, 65_536).is_ok() && validate_h2_request(&h2s, &sec_cfg).is_ok(), &format!("H2-SMUG-ACCEPTED CASE {i}"));
    }
    {
        let (mut st_enc, mut st_dec, mut st_sc, mut wire) = (marbhttp_h2::HpackEncoder::new(4096), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
        for blk_idx in 0..2 {
            wire.clear();
            st_enc.encode_into(poison_hdrs, &mut wire);
            fail_if(11, st_dec.decode_into(&wire, &mut st_sc, 65_536).is_ok() && validate_h2_request(&st_sc, &sec_cfg).is_ok(), &format!("H2-STATEFUL-HPACK-POISON-ACCEPTED BLK {blk_idx}"));
        }
        for (i, &bad_tsu) in [&b"\x82\x20"[..], b"\x3f\xe2\x1f"].iter().enumerate() {
            fail_if(11, st_dec.decode_into(bad_tsu, &mut st_sc, 65_536).is_ok(), &format!("H2-STATEFUL-HPACK-TSU-ACCEPTED CASE {i}"));
        }
        st_enc.set_max_table_size(128);
        wire.clear();
        st_enc.encode_into(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/ok"), (b":authority", b"a.example"), (b"x-trace", b"seq-2")], &mut wire);
        fail_if(11, st_dec.decode_into(&wire, &mut st_sc, 65_536).is_err() || validate_h2_request(&st_sc, &sec_cfg).is_err(), "H2-STATEFUL-HPACK-SHRINK-FAILED");
    }
    for (i, &raw) in h3_res.iter().enumerate() {
        fail_if(12, parse_h3_frame(raw, 65_536).is_ok(), &format!("H3-RESERVED-FRAME-ACCEPTED CASE {i}"));
    }
    for (i, &blk) in h3_smug.iter().enumerate() {
        fail_if(12, h3d.decode_field_section(blk, &mut h3s, 65_536).is_ok() && validate_h3_request(&h3s, &sec_cfg).is_ok(), &format!("H3-SMUG-QPACK-ACCEPTED CASE {i}"));
    }
    {
        let (mut qenc, mut qdec, mut qsc, mut es, mut fb) = (marbhttp_h3::QpackEncoder::new(4096, true), QpackDecoder::new(4096, 4), QpackScratch::new(), Vec::new(), Vec::new());
        for blk_idx in 0..2 {
            es.clear();
            fb.clear();
            qenc.encode_field_section(poison_hdrs, &mut fb, Some(&mut es));
            fail_if(
                12,
                qdec.feed_encoder_stream(&es).is_ok() && qdec.decode_field_section(&fb, &mut qsc, 65_536).is_ok() && validate_h3_request(&qsc, &sec_cfg).is_ok(),
                &format!("H3-STATEFUL-QPACK-POISON-ACCEPTED BLK {blk_idx}"),
            );
        }
        fail_if(12, QpackDecoder::new(64, 0).feed_encoder_stream(&[0x3f, 0xe1, 0x1f]).is_ok(), "H3-STATEFUL-QPACK-CAP-OVERFLOW-ACCEPTED");
        fail_if(12, QpackDecoder::new(4096, 0).decode_field_section(&[0x02, 0x00, 0x80], &mut qsc, 65_536).is_ok(), "H3-STATEFUL-QPACK-RIC-OOB-ACCEPTED");
    }
    println!("chunked={} range={} h2={} h3={} body={} cond={} uri={} hmap={} fails={:?}", r.totals[2], r.totals[5], r.totals[6], r.totals[7], r.totals[8], r.totals[9], r.totals[10], r.totals[11], r.fails);
    r
}

fn main() -> ExitCode {
    run_help_only_bin("sec_diff", run_sec_diff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec_diff_suite_and_report_flags() {
        let stride = if cfg!(debug_assertions) { 8 } else { 1 };
        let tc = |s: &[u8]| (0..s.len()).step_by(stride).count() + 1;
        let r = run_sec_diff_with_stride(stride);
        assert_eq!(r.totals, [tc(bench::REQ_B430), tc(RESP_SAMPLE), tc(CHUNKED_SAMPLE), 45, 16, tc(RANGE_SAMPLE), tc(H2_SAMPLE), tc(H3_SAMPLE), tc(BODY_SAMPLE), tc(COND_SAMPLE), tc(URI_SAMPLE), tc(HMAP_SAMPLE)]);
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
        let clean = SecDiffReport { totals: [431, 200, 50, 18, 12, 34, 16, 9, 35, 30, 46, 53], fails: [0; 17] };
        assert!(!clean.has_failures() && clean.exit_code() == ExitCode::SUCCESS);
        (0..17).for_each(|i| {
            let mut f = clean;
            f.fails[i] = 1;
            assert!(f.has_failures() && f.exit_code() == ExitCode::FAILURE);
        });
        assert_eq!((bench::parse_help_only(["--help"]).unwrap(), bench::parse_help_only(["-h"]).unwrap(), bench::parse_help_only::<[&str; 0], _>([]).unwrap()), (true, true, false));
        assert!(bench::parse_help_only(["--unknown"]).is_err());
    }
}
