use bench::{
    diff_oracle::{
        all_oracle_seeds, record_capped, run_http_message_oracle_raw, verify_chunked_parity_verdict, verify_static_protocol_invariants, verify_uri_invariants_verdict, HttpMessageOracle, HttpOracleFailure, RequestOracle,
        ResponseOracle, MODE_BODY, MODE_COND, MODE_H2, MODE_H3, MODE_HMAP, MODE_RANGE, ORACLE_MODES,
    },
    run_help_only_bin, DiffReport, SHARED_REJECT_CHUNKED, SHARED_REJECT_H1_REQUESTS,
};
use marbhttp_h2::{validate_h2_request, HeaderBlockScratch, HpackDecoder};
use marbhttp_h3::{parse_h3_frame, validate_h3_request, QpackDecoder, QpackScratch};
use marbhttp_header_secure::SecureConfig;
use std::process::ExitCode;

const RESP_SAMPLE: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 128\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nX-Request-Id: req-0192837465\r\n\r\n";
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
    let record_fail = |kind: HttpOracleFailure, msg: String, ctx: &str, cap: usize, strict_m: &mut usize, r: &mut SecDiffReport| {
        let slot = match kind {
            HttpOracleFailure::Strict => {
                record_capped(strict_m, cap, || format!("{ctx} {msg}"));
                return;
            }
            HttpOracleFailure::Ntex => 2,
            HttpOracleFailure::Span => 5,
            HttpOracleFailure::PrefixOob | HttpOracleFailure::SecureMonotonic => 6,
            HttpOracleFailure::Lazy => 7,
            HttpOracleFailure::Resume => 8,
            HttpOracleFailure::Framing => 13,
        };
        record_capped(&mut r.fails[slot], cap, || format!("{ctx} {msg}"));
    };
    for len in (0..sample.len()).step_by(trunc_stride).chain(std::iter::once(sample.len())) {
        trunc_n += 1;
        let ctx = format!("TRUNC trunc={len}");
        let (_, sp, sec_ok) = run_http_message_oracle_raw::<M>(&sample[..len], None, false, |k, m| record_fail(k, m, &ctx, 5, &mut tm, r));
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
        let ctx = format!("CASE {i}");
        let (_, sp, sec_ok) = run_http_message_oracle_raw::<M>(buf, Some(i), false, |k, m| record_fail(k, m, &ctx, usize::MAX, &mut cm, r));
        if sec_ok != exp {
            record_capped(&mut r.fails[6], usize::MAX, || format!("SECURE-{}-VERDICT CASE {i} expected_accept={exp} got={sec_ok}", M::TAG));
        }
        if exp && sp.is_none() {
            record_capped(&mut r.fails[5], usize::MAX, || format!("FAST-VS-STRICT-{}-DIFF CASE {i} valid case rejected", M::TAG));
        }
    }
    for (i, &buf) in valid.iter().enumerate() {
        let ctx = format!("VALID {i}");
        let mut strict_fail = 0usize;
        let (_, sp, sec_ok) = run_http_message_oracle_raw::<M>(buf, Some(i), false, |k, m| record_fail(k, m, &ctx, usize::MAX, &mut strict_fail, r));
        r.fails[5] += strict_fail;
        if sp.is_none() {
            record_capped(&mut r.fails[5], usize::MAX, || format!("FAST-VS-STRICT-{}-DIFF {i} valid case rejected", M::TAG));
        }
        if !sec_ok {
            record_capped(&mut r.fails[6], usize::MAX, || format!("SECURE-{}-VALID-REJECT {i}", M::TAG));
        }
    }
    (trunc_n, tm, hand.len(), cm)
}

fn rejects_decompression_bomb<C: marbhttp_body::codec::StreamCodec>(codec: &mut C, wire: &[u8], max_steps: usize) -> bool {
    use marbhttp_body::codec::CodecError;
    let (mut out, mut pos) = ([0u8; 256], 0usize);
    for _ in 0..max_steps {
        match codec.process(&wire[pos..], &mut out, true) {
            Ok(step) => {
                pos += step.consumed;
                if step.finished {
                    return false;
                }
            }
            Err(CodecError::ExpansionRatioExceeded | CodecError::DecompressedTooLarge) => return true,
            Err(_) => return false,
        }
    }
    false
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
    {
        use marbhttp_body::codec::{BoundedDecoder, CodecError, DecompressionGuard, DecompressionGuardConfig, GzipDecoder, GzipEncoder, StreamCodec as _};
        let mut g = DecompressionGuard::new(DecompressionGuardConfig::new().with_max_output_bytes(128).with_max_expansion_ratio(4).with_ratio_grace_bytes(16));
        fail_if(13, g.record(1, 21) != Err(CodecError::ExpansionRatioExceeded) || g.latched_error() != Some(CodecError::ExpansionRatioExceeded), "DECOMP-GUARD-RATIO-FAILED");
        g.reset();
        fail_if(13, g.record(200, 129) != Err(CodecError::DecompressedTooLarge) || g.latched_error() != Some(CodecError::DecompressedTooLarge), "DECOMP-GUARD-CEILING-FAILED");
        let bomb_guard = DecompressionGuardConfig::new().with_max_output_bytes(512).with_max_expansion_ratio(5).with_ratio_grace_bytes(32);
        let (bomb_plain, mut gz_wire) = (vec![b'A'; 4096], vec![0u8; 512]);
        if let Ok(p) = GzipEncoder::new().process(&bomb_plain, &mut gz_wire, true) {
            gz_wire.truncate(p.produced);
            let mut bdec = BoundedDecoder::new(GzipDecoder::new(), bomb_guard);
            fail_if(13, !rejects_decompression_bomb(&mut bdec, &gz_wire, 32), "DECOMP-GUARD-GZIP-BOMB-ACCEPTED");
        }
        {
            use marbhttp_body::codec::{BrotliEncoder, ContentEncodingDecoder, ZstdDecoder};
            use marbhttp_body_secure::{
                timeout::{BodyTimeoutConfig, BodyTimeoutError, BodyTimeoutGuard},
                SecureDecompressionConfig,
            };
            use std::io::{Cursor, Read as _};
            use std::time::Duration;
            fail_if(13, ContentEncodingDecoder::from_header_with_max_depth(b"gzip, deflate, gzip", 2).err() != Some(CodecError::EncodingDepthExceeded), "CE-DECODER-MAX-DEPTH-BYPASSED");
            for unsup in [b"lz4".as_slice(), b"x-unknown".as_slice()] {
                fail_if(13, ContentEncodingDecoder::from_header_with_max_depth(unsup, 4).err() != Some(CodecError::UnsupportedEncoding), "CE-DECODER-UNSUPPORTED-ACCEPTED");
            }
            let br_plain = b"sec-diff-brotli-positive-check";
            let mut br_wire = vec![0u8; 128];
            let br_enc = BrotliEncoder::new().process(br_plain, &mut br_wire, true);
            fail_if(13, !br_enc.as_ref().is_ok_and(|p| p.finished && p.consumed == br_plain.len()), "CE-ENCODER-BR-FAILED");
            if let Ok(p) = br_enc {
                br_wire.truncate(p.produced);
                let mut br_dec_out = [0u8; 128];
                let br_dec_ok = ContentEncodingDecoder::from_header_with_max_depth(b"br", 4)
                    .and_then(|mut d| d.process(&br_wire, &mut br_dec_out, true))
                    .is_ok_and(|dp| dp.finished && dp.consumed == br_wire.len() && &br_dec_out[..dp.produced] == br_plain);
                fail_if(13, !br_dec_ok, "CE-DECODER-BR-FAILED");
            }
            let mut ce_bomb = ContentEncodingDecoder::from_header_guarded(b"gzip", 2, bomb_guard).expect("guarded ce");
            fail_if(13, !rejects_decompression_bomb(&mut ce_bomb, &gz_wire, 32), "CE-DECODER-GUARDED-BOMB-ACCEPTED");
            let zstd_bomb = bench::zstd_fixtures::rle_frame(b'A', 8192, false);
            let zstd_big_win = bench::zstd_fixtures::oversized_window_frame(14);
            let mut z_bounded = BoundedDecoder::new(ZstdDecoder::new(), bomb_guard);
            fail_if(13, !rejects_decompression_bomb(&mut z_bounded, &zstd_bomb, 64), "DECOMP-GUARD-ZSTD-BOMB-ACCEPTED");
            let mut z_ce_bomb = ContentEncodingDecoder::from_header_guarded_with_max_zstd_window(b"zstd", 2, bomb_guard, 128 * 1024).expect("guarded zstd ce");
            fail_if(13, !rejects_decompression_bomb(&mut z_ce_bomb, &zstd_bomb, 64), "CE-DECODER-ZSTD-BOMB-ACCEPTED");
            let mut out = [0u8; 256];
            let mut z_sec_bomb_out = Vec::new();
            let z_sec_bomb_res = SecureDecompressionConfig::new().with_limits(bomb_guard).zstd_reader(Cursor::new(&zstd_bomb)).read_to_end(&mut z_sec_bomb_out);
            fail_if(13, z_sec_bomb_res.is_ok(), "SECURE-ZSTD-READER-BOMB-ACCEPTED");
            let mut z_win_bounded = BoundedDecoder::new(ZstdDecoder::with_max_window_bytes(4096), bomb_guard);
            fail_if(13, z_win_bounded.process(&zstd_big_win, &mut out, true) != Err(CodecError::DecompressedTooLarge), "ZSTD-BOUNDED-OVERSIZED-WINDOW-ACCEPTED");
            let mut z_win_ce = ContentEncodingDecoder::from_header_guarded_with_max_zstd_window(b"zstd", 2, bomb_guard, 4096).expect("guarded zstd win ce");
            fail_if(13, z_win_ce.process(&zstd_big_win, &mut out, true) != Err(CodecError::DecompressedTooLarge), "CE-DECODER-ZSTD-OVERSIZED-WINDOW-ACCEPTED");
            let mut z_sec_win_out = Vec::new();
            let z_sec_win_res = SecureDecompressionConfig::new().with_max_zstd_window_bytes(4096).zstd_reader(Cursor::new(&zstd_big_win)).read_to_end(&mut z_sec_win_out);
            fail_if(13, z_sec_win_res.is_ok(), "SECURE-ZSTD-READER-OVERSIZED-WINDOW-ACCEPTED");
            let mut tg = BodyTimeoutGuard::new(
                BodyTimeoutConfig::new().with_idle_timeout(Some(Duration::from_secs(5))).with_total_deadline(Some(Duration::from_secs(10))).with_min_bytes_per_sec(100).with_throughput_grace(Duration::from_secs(1)),
            );
            fail_if(13, tg.record_progress(10, Duration::from_secs(0)).is_err(), "BODY-TIMEOUT-INIT-FAILED");
            fail_if(13, tg.record_progress(1, Duration::from_secs(2)) != Err(BodyTimeoutError::ThroughputTooLow), "BODY-TIMEOUT-SLOWLORIS-ACCEPTED");
            fail_if(13, tg.record_progress(10_000, Duration::from_secs(2)) != Err(BodyTimeoutError::ThroughputTooLow), "BODY-TIMEOUT-LATCH-BYPASSED");
            {
                // Wave 90-91 security checks: RFC 9530 digest tamper, decompression allowlist, zstd dict mismatch.
                use marbhttp_body::codec::{AllowedEncodings, ZstdDecoder, ZstdDecoderDictionary, ZstdEncoder, ZstdEncoderDictionary};
                use marbhttp_body::digest::{BodyDigestHasher, DigestAlgorithms};
                use marbhttp_body_secure::digest::{DigestVerifier, DigestVerifyError};
                use marbhttp_header_secure::digest::ContentDigest;
                let mut h = BodyDigestHasher::new(DigestAlgorithms::sha256());
                h.update(b"authentic-body");
                let sfv = h.finalize().to_sfv_vec().unwrap_or_default();
                let cd_ok = ContentDigest::parse(&sfv).ok().and_then(|cd| DigestVerifier::from_content_digest(&cd).ok()).is_some_and(|mut v| {
                    v.update(b"tampered-body");
                    v.verify() == Err(DigestVerifyError::DigestMismatch)
                });
                fail_if(13, !cd_ok, "RFC9530-DIGEST-TAMPER-ACCEPTED");
                let allow_only_gz = SecureDecompressionConfig::new().with_allowed_encodings(AllowedEncodings::none().with_gzip(true));
                fail_if(13, allow_only_gz.decoder_for_encoding(b"zstd").is_ok(), "DECOMP-ALLOWLIST-ZSTD-BYPASSED");
                fail_if(13, allow_only_gz.decoder_for_encoding(b"br").is_ok(), "DECOMP-ALLOWLIST-BR-BYPASSED");
                let enc_d = ZstdEncoderDictionary::from_raw(b"dict-A-shared-content-0123456789abcdef").ok();
                let wrong_d = ZstdDecoderDictionary::from_raw(b"dict-B-different-content-fedcba9876543210").ok();
                if let (Some(ed), Some(wd)) = (enc_d, wrong_d) {
                    let src = b"dict-A-shared-content-0123456789abcdef-payload";
                    let mut zw = [0u8; 128];
                    if let Ok(ep) = ZstdEncoder::new().with_checksum(true).with_dictionary(ed).process(src, &mut zw, true) {
                        let mut zout = [0u8; 128];
                        let wrong_ok = ZstdDecoder::with_dictionary(wd).process(&zw[..ep.produced], &mut zout, true).is_ok_and(|dp| &zout[..dp.produced] == src);
                        fail_if(13, wrong_ok, "ZSTD-WRONG-DICT-ACCEPTED");
                    }
                }
            }
            {
                // Wave 90-91 header-secure & H3/H2 security checks: CookieJar SameSite/CHIPS, CORS PNA, Forwarded CIDR, Proxy-Status, WebTransport OriginPolicy, GOAWAY disposition.
                use marbhttp_header_secure::{
                    cookie::{CookieJar, CookieRequestContext},
                    cors::{CorsAllowedOrigins, CorsMethod, CorsMethodMask, CorsPolicy, CorsRejectReason},
                    forwarded::{resolve_x_forwarded_for_client_cidrs, Ipv4Cidr},
                    IpCidr,
                };
                let mut jar = CookieJar::with_seed(91);
                let _ = jar.store_raw_in_context(b"s=1; Path=/; Secure; SameSite=Strict", b"api.example", b"/", true, 1_700_000_000, CookieRequestContext::SAME_SITE);
                let mut xs_hdr = Vec::new();
                let _ = jar.write_cookie_header_in_context(b"api.example", b"/", true, 1_700_000_001, CookieRequestContext::CROSS_SITE_SUBRESOURCE, &mut xs_hdr);
                fail_if(14, !xs_hdr.is_empty(), "COOKIE-JAR-SAMESITE-STRICT-LEAKED-CROSS-SITE");
                let mut mm = CorsMethodMask::EMPTY;
                mm.insert(CorsMethod::Get);
                let pna_pol = CorsPolicy::new(CorsAllowedOrigins::Exact(b"https://app.example")).with_methods(mm);
                fail_if(14, pna_pol.evaluate_preflight_with_pna(Some(b"https://app.example"), Some(b"GET"), None, Some(b"true")) != Err(CorsRejectReason::PrivateNetworkNotAllowed), "CORS-PNA-BYPASSED");
                let trusted = [IpCidr::V4(Ipv4Cidr::parse(b"10.0.0.0/8").expect("valid cidr"))];
                fail_if(14, resolve_x_forwarded_for_client_cidrs([b"1.2.3.4, 198.51.100.7".as_slice()], &trusted) != Ok(Some(b"198.51.100.7".as_slice())), "FORWARDED-CIDR-SPOOF-ACCEPTED");
                fail_if(12, marbhttp_h3::check_same_origin(b"https://evil.example", b"https", b"wt.example"), "WT-CROSS-ORIGIN-ACCEPTED");
                fail_if(12, marbhttp_h3::masque::parse_proxy_status(b"edge; error=bad\r\nX-Inject: 1").is_ok(), "PROXY-STATUS-CRLF-ACCEPTED");
                // Wave 92-94 security checks: redirect credential/referer stripping + CRLF rejection in CDN-Cache-Control, Baggage, Traceparent, Tracestate.
                use marbhttp_header_secure::{
                    baggage::Baggage,
                    cdn_cache::CdnCacheControl,
                    redirect::{sanitize_redirect_headers, RedirectRelation},
                    trace_context::{Traceparent, Tracestate},
                    HeaderMap, KnownHeader,
                };
                let mut rmap = HeaderMap::new();
                let _ = rmap.insert(KnownHeader::Authorization, b"Bearer secret");
                let _ = rmap.insert(KnownHeader::Cookie, b"sid=1");
                let _ = rmap.insert(KnownHeader::Referer, b"https://a.example/secret");
                let _ = rmap.insert_sensitive(b"x-api-key", b"k-123");
                fail_if(
                    14,
                    sanitize_redirect_headers(&mut rmap, b"https://a.example/x", b"http://a.example/y") != Ok(RedirectRelation::SchemeDowngrade)
                        || rmap.get(KnownHeader::Authorization).is_some()
                        || rmap.get(KnownHeader::Cookie).is_some()
                        || rmap.get(KnownHeader::Referer).is_some()
                        || rmap.get(b"x-api-key").is_some(),
                    "REDIRECT-DOWNGRADE-CREDENTIAL-LEAK",
                );
                fail_if(14, CdnCacheControl::parse(b"max-age=60\r\nX-Inject: 1").is_ok(), "CDN-CACHE-CONTROL-CRLF-ACCEPTED");
                fail_if(14, Baggage::parse(b"k=v\r\nX-Inject: 1").is_ok(), "BAGGAGE-CRLF-ACCEPTED");
                fail_if(14, Traceparent::parse(b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n").is_ok(), "TRACEPARENT-CRLF-ACCEPTED");
                fail_if(14, Tracestate::parse(b"rojo=1\r\nX-Inject: 1").is_ok(), "TRACESTATE-CRLF-ACCEPTED");
            }
        }
        {
            use marbhttp_header_secure::{HeaderMap, KnownHeader};
            let mut hm = HeaderMap::new();
            let _ = hm.append(KnownHeader::Authorization, b"Bearer secret1");
            let _ = hm.append(KnownHeader::Host, b"safe.example");
            let _ = hm.append(KnownHeader::Authorization, b"Bearer secret2");
            let _ = hm.append(b"x-keep", b"v1");
            let _ = hm.append(b"x-strip", b"s1");
            let _ = hm.append(b"x-keep", b"v2");
            hm.retain(|k, _| !k.eq_ignore_ascii_case(b"authorization") && !k.eq_ignore_ascii_case(b"x-strip"));
            fail_if(
                16,
                hm.contains_key(KnownHeader::Authorization)
                    || hm.get(KnownHeader::Authorization).is_some()
                    || hm.contains_key(b"x-strip".as_slice())
                    || hm.len() != 3
                    || hm.get_all(b"x-keep".as_slice()).collect::<Vec<_>>() != vec![b"v1".as_slice(), b"v2".as_slice()],
                "HMAP-RETAIN-SENSITIVE-LEAK",
            );
        }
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
