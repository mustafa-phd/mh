use bench::{
    die_arg,
    diff_oracle::{
        all_oracle_seeds, apply_byte_mutation, log_capped, parse_iters_cli as parse_iters, run_http_message_oracle, verify_combinator_request_if_applicable, verify_combinator_response_if_applicable,
        verify_static_protocol_invariants, HttpMessageOracle, HttpOracleFailure, RequestOracle, ResponseOracle, Rng, MODE_BODY, MODE_CHUNKED, MODE_COND, MODE_H2, MODE_H3, MODE_HMAP, MODE_RANGE, MODE_REQ, MODE_RESP,
        MODE_URI, MUT_CODES, MUT_METHODS, MUT_TOKS_BINARY, MUT_TOKS_CHUNKED, MUT_TOKS_COND, MUT_TOKS_HTTP, MUT_TOKS_RANGE, MUT_TOKS_URI, ORACLE_MODES,
    },
    DiffReport,
};
use std::process::ExitCode;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DiffFuzzReport {
    totals: [usize; 10],
    agrees: [usize; 10],
    fails: [usize; 14],
}

impl DiffReport for DiffFuzzReport {
    fn has_failures(&self) -> bool {
        self.fails.iter().any(|&c| c > 0)
    }
}

fn push_all(out: &mut Vec<u8>, parts: &[&[u8]]) {
    for p in parts {
        out.extend_from_slice(p);
    }
}

fn push_varint(rng: &mut Rng, out: &mut Vec<u8>, v: u64) {
    let nm = rng.below(5) == 0;
    if !nm && v < 64 {
        out.push(v as u8);
    } else if !nm && v < 16_384 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1u64 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&((v & ((1u64 << 62) - 1)) | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn gen_http1(rng: &mut Rng, resp: bool, out: &mut Vec<u8>) {
    const M: &[&[u8]] = &[b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"CONNECT", b"PATCH", b"FOO"];
    const T: &[&[u8]] = &[b"/", b"/v1/items?a=1&b=2", b"/a/b/../c%20d", b"http://example.com:8080/x", b"example.com:443", b"*"];
    const V: &[&[u8]] = &[b"HTTP/1.1", b"HTTP/1.0", b"HTTP/1.1 ", b"HTTP/2.0"];
    const C: &[(&[u8], &[u8])] = &[(b"100", b"Continue"), (b"101", b"Switching Protocols"), (b"200", b"OK"), (b"204", b"No Content"), (b"304", b"Not Modified"), (b"404", b"Not Found"), (b"503", b"Service Unavailable")];
    const RH: &[(&[u8], &[u8])] = &[
        (b"Host", b"example.com"),
        (b"Content-Length", b"5"),
        (b"Content-Length", b"0"),
        (b"Content-Length", b"+5"),
        (b"Transfer-Encoding", b"chunked"),
        (b"Transfer-Encoding", b"gzip, chunked"),
        (b"Transfer-Encoding", b"chunked, identity"),
        (b"Connection", b"keep-alive"),
        (b"Connection", b"Upgrade, HTTP2-Settings"),
        (b"Upgrade", b"h2c"),
        (b"HTTP2-Settings", b"AAMAAABkAAQCAAAAAAIAAAAA"),
        (b"Cache-Control", b"max-age=60, no-cache"),
        (b"Range", b"bytes=0-499"),
        (b"X-Trace", b"abc-123"),
    ];
    const SH: &[(&[u8], &[u8])] = &[
        (b"Content-Length", b"0"),
        (b"Content-Length", b"12"),
        (b"Transfer-Encoding", b"chunked"),
        (b"Connection", b"Upgrade"),
        (b"Upgrade", b"h2c"),
        (b"ETag", b"\"v1\""),
        (b"Cache-Control", b"no-store"),
        (b"X-Id", b"42"),
    ];
    let eol = match rng.below(12) {
        0 => &b"\n"[..],
        1 if !resp => b"\r",
        _ => b"\r\n",
    };
    if resp {
        let &(code, reason) = rng.pick(C);
        push_all(out, &[if rng.below(4) == 0 { &b"HTTP/1.0 "[..] } else { b"HTTP/1.1 " }, code, b" ", reason, eol]);
    } else {
        let sp = if rng.below(10) == 0 { &b"\t"[..] } else { b" " };
        push_all(out, &[*rng.pick(M), sp, *rng.pick(T), sp, *rng.pick(V), eol]);
    }
    let (hdrs, count) = if resp { (SH, rng.below(4)) } else { (RH, 1 + rng.below(5)) };
    for _ in 0..count {
        let &(k, v) = rng.pick(hdrs);
        if !resp && rng.below(12) == 0 {
            out.push(if rng.below(2) == 0 { b' ' } else { b'\t' });
        }
        out.extend_from_slice(k);
        if !resp && rng.below(12) == 0 {
            out.push(b' ');
        }
        push_all(out, &[b": ", v, eol]);
    }
    out.extend_from_slice(eol);
    if !resp && rng.below(6) == 0 {
        out.extend_from_slice(b"GET /smug HTTP/1.1\r\nHost: b\r\n\r\n");
    }
}

fn gen_structured(rng: &mut Rng, kind: u8, seeds: &[&[u8]], out: &mut Vec<u8>) {
    const EXTS: &[&[u8]] = &[b"", b";ext=1", b";q=\"a\\\"b\"", b";bad=\"unterm", b" ;sp=1"];
    const TRLS: &[&[u8]] = &[b"X-Sig: abc\r\n", b"Content-Length: 5\r\n", b"Host: evil.com\r\n", b"X_Under: 1\r\n"];
    const RP: &[&[u8]] = &[b"0-499", b"500-999", b"-200", b"9000-", b"10-5", b"-0", b"18446744073709551615-"];
    const UH: &[&[u8]] = &[b"example.com", b"api.example.com:8443", b"[::1]:8080", b"[2001:db8::1]:443", b"127.0.0.1:80", b"example.com:65536", b"evil.com\\@good.com", b"a@b@c.com"];
    const UP: &[&[u8]] = &[b"/", b"/v1/items", b"/a/b/../c", b"/a/./b/../c", b"/a//b/..", b"/%2e%2e/x", b"/a%20b%2Fc", b"/bad%ZZ", b"/a b", b"/a\x00b"];
    const UQ: &[&[u8]] = &[b"", b"?a=1&b=2", b"?empty=&flag", b"?k=%2F"];
    out.clear();
    match kind {
        0 | 1 => gen_http1(rng, kind == 1, out),
        2 => {
            let eol = if rng.below(10) == 0 { &b"\n"[..] } else { b"\r\n" };
            for _ in 0..rng.below(3) {
                let sz = rng.below(12) + 1;
                if rng.below(12) == 0 {
                    out.extend_from_slice(b"10000000000000000");
                } else {
                    let _ = std::io::Write::write_fmt(out, format_args!("{sz:x}"));
                }
                push_all(out, &[*rng.pick(EXTS), eol]);
                out.extend(std::iter::repeat_n(b'x', if rng.below(10) == 0 { sz.saturating_sub(1) } else { sz }));
                out.extend_from_slice(eol);
            }
            push_all(out, &[b"0", eol]);
            if rng.below(3) == 0 {
                out.extend_from_slice(rng.pick(TRLS));
            }
            out.extend_from_slice(eol);
            if rng.below(6) == 0 {
                out.extend_from_slice(b"GET /next HTTP/1.1\r\n");
            }
        }
        3 => match rng.below(4) {
            0 => {
                out.extend_from_slice(b"bytes=");
                for i in 0..1 + rng.below(3) {
                    if i > 0 {
                        out.extend_from_slice(b", ");
                    }
                    out.extend_from_slice(rng.pick(RP));
                }
            }
            1 => _ = std::io::Write::write_fmt(out, format_args!("bytes {}-{}/{}", rng.below(500), 500 + rng.below(500), 1000 + rng.below(500))),
            2 => _ = std::io::Write::write_fmt(out, format_args!("bytes */{}", 1 + rng.below(10_000))),
            _ => out.extend_from_slice(if rng.below(2) == 0 { b"\"etag-1\"" } else { b"W/\"etag-1\"" }),
        },
        4 => {
            if rng.below(2) == 0 {
                for _ in 0..1 + rng.below(3) {
                    let (ft, fl, sid) = (*rng.pick(&[0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x10]), *rng.pick(&[0x00u8, 0x01, 0x04, 0x05, 0x08, 0x20]), *rng.pick(&[0u32, 1, 2, 3, 5]));
                    let pl: &[u8] = match ft {
                        0x00 => b"hello",
                        0x01 | 0x09 => b"\x82\x87\x84",
                        0x04 => b"\x00\x03\x00\x00\x00\x80",
                        0x05 => b"\x00\x00\x00\x02\x82\x87\x84",
                        0x06 => b"12345678",
                        0x08 => b"\x00\x00\x01\x00",
                        0x10 => b"\x00\x00\x00\x01u=1, i",
                        _ => b"\x00\x00\x00\x00",
                    };
                    let l = pl.len() as u32;
                    push_all(out, &[&[(l >> 16) as u8, (l >> 8) as u8, l as u8, ft, fl], &sid.to_be_bytes(), pl]);
                }
            } else {
                if rng.below(3) == 0 {
                    out.extend_from_slice(rng.pick(&[&b"\x3f\xe1\x1f"[..], b"\x20", b"\x3f\x61"]));
                }
                out.extend_from_slice(&[0x82, 0x87, 0x84]);
                out.extend_from_slice(rng.pick(&[
                    &b"\x00\x11transfer-encoding\x07chunked"[..],
                    b"\x00\x03x-a\x0bv\r\nX-Smug: 1",
                    b"\x40\x07x-trace\x05dyn-1\xbe",
                    b"\x40\x07x-trace\x05dyn-1\x40\x06x-next\x05dyn-2\xbe\xbf",
                    b"\x00\x04Host\x05a.com",
                    b"\x00\x02te\x08trailers",
                ]));
            }
        }
        5 => out.extend_from_slice(rng.pick(seeds)),
        6 => match rng.below(4) {
            0 => {
                for _ in 0..1 + rng.below(3) {
                    let ft = *rng.pick(&[0x00u64, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0d, 0x4d, 0x0f0700]);
                    let pl: &[u8] = match ft {
                        0x00 => b"hello",
                        0x01 => b"\x00\x00\xd1\xd7\xc1",
                        0x03 | 0x0d => b"\x01",
                        0x04 => b"\x06\x40\x40",
                        0x05 => b"\x00\x00\x00\xd1\xd7\xc1",
                        0x07 => b"\x04",
                        0x4d => b"ext",
                        0x0f0700 => b"\x00u=1, i",
                        _ => b"",
                    };
                    push_varint(rng, out, ft);
                    push_varint(rng, out, pl.len() as u64);
                    out.extend_from_slice(pl);
                }
            }
            1 => {
                out.extend_from_slice(&[if rng.below(5) == 0 { 0x02 } else { 0x00 }, 0x00, 0xd1, 0xd7, 0xc1]);
                if rng.below(3) == 0 {
                    out.extend_from_slice(b"\x23x-a\x0bv\r\nX-Smug: 1");
                }
            }
            2 => out.extend_from_slice(rng.pick(&[&b"\x01\x00"[..], b"\x54\x00", b"\x41\x00", b"\xb8\xae\x00", b"\x68\x43\x04\x00\x00\x00\x00"])),
            _ => out.extend_from_slice(rng.pick(&[&b"\x3f\xe1\x1f\xc0\x07api.com"[..], b"\x3f\x61\x45x-dyn\x03val", b"\x02\x00\x80\xd1\xd7\xc1"])),
        },
        8 => match rng.below(4) {
            0 => push_all(out, &[*rng.pick(UP), *rng.pick(UQ)]),
            1 => push_all(out, &[*rng.pick(&[&b"http://"[..], b"https://"]), *rng.pick(UH), *rng.pick(UP), *rng.pick(UQ)]),
            2 => out.extend_from_slice(rng.pick(UH)),
            _ => out.push(b'*'),
        },
        7 if rng.below(2) == 0 => out.extend_from_slice(rng.pick(&[
            &b"--bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--bnd--\r\n"[..],
            b"--bnd\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n01234\r\n--bnd--\r\n",
            b"form-data; name=\"f\"; filename=\"a.txt\"",
            b"event: msg\ndata: hi\nid: 1\nretry: 500\n\n",
            b":keepalive\r\ndata: line1\r\ndata: line2\r\n\r\n",
            b"a=1&b=hello+world%21&c=%20",
            b"k=%00&bad=%ZZ&u=%ff",
            b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"\x78\x9c\x03\x00\x00\x00\x00\x01",
            b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xed\xc1\x01\x0d\x00\x00\x00\xc2\xa0\xf7\x4f\x6d\x0e\x37\xa0\x00\x00\x00",
            b"gzip, deflate",
            b"identity, gzip, gzip, gzip",
            b"deflate, x-gzip",
        ])),
        _ => {
            let len = rng.below(48);
            out.extend((0..len).map(|_| rng.next_u64() as u8));
        }
    }
}

fn mutate_in_place(rng: &mut Rng, v: &mut Vec<u8>, kind: u8) {
    let (toks, op) = (
        match kind {
            2 => MUT_TOKS_CHUNKED,
            3 => MUT_TOKS_RANGE,
            4 | 6 | 7 => MUT_TOKS_BINARY,
            5 => MUT_TOKS_COND,
            8 => MUT_TOKS_URI,
            _ => MUT_TOKS_HTTP,
        },
        rng.below(7),
    );
    match op {
        0..=3 => apply_byte_mutation(rng, v, toks, op),
        4 if kind >= 2 => apply_byte_mutation(rng, v, toks, 4),
        5 if kind == 2 => v.extend_from_slice(b"GET /next HTTP/1.1\r\n"),
        5 if kind >= 3 => v.push(rng.next_u64() as u8),
        6 if kind >= 4 => apply_byte_mutation(rng, v, toks, 5),
        4 | 5 if kind < 2 => {
            let line_count = v.iter().filter(|&&b| b == b'\n').count() + 1;
            if line_count > 3 {
                let target = 1 + rng.below(line_count - 2);
                let (mut cur, mut start) = (0usize, 0usize);
                while cur < target {
                    if let Some(rel) = v[start..].iter().position(|&b| b == b'\n') {
                        start += rel + 1;
                        cur += 1;
                    } else {
                        break;
                    }
                }
                let end = v[start..].iter().position(|&b| b == b'\n').map_or(v.len(), |r| start + r + 1);
                if op == 4 {
                    v.drain(start..end);
                } else {
                    let len = end - start;
                    v.reserve(len);
                    let old_len = v.len();
                    v.resize(old_len + len, 0);
                    v.copy_within(end..old_len, end + len);
                    v.copy_within(start..end, end);
                }
            }
        }
        6 if kind == 1 && v.len() >= 12 && v.starts_with(b"HTTP/1.") => v[9..12].copy_from_slice(MUT_CODES[rng.below(MUT_CODES.len())]),
        6 if kind == 0 => {
            if let Some(sp) = v.iter().position(|&b| b == b' ') {
                v.splice(..sp, MUT_METHODS[rng.below(MUT_METHODS.len())].iter().copied());
            }
        }
        _ => {}
    }
}

fn next_fuzz_buf(rng: &mut Rng, it: usize, kind: u8, seeds: &[&[u8]], buf: &mut Vec<u8>) {
    if it.is_multiple_of(2) {
        gen_structured(rng, kind, seeds, buf);
    } else {
        buf.clear();
        buf.extend_from_slice(seeds[rng.below(seeds.len())]);
    }
    (0..if it.is_multiple_of(2) { rng.below(2) } else { 1 + rng.below(3) }).for_each(|_| mutate_in_place(rng, buf, kind));
}

fn run_http<M: HttpMessageOracle>(rng: &mut Rng, iters: usize, stride: usize, seeds: &[&[u8]], r: &mut DiffFuzzReport) {
    let (mut shown, idx, mut buf) = (0usize, usize::from(M::IS_RESPONSE), Vec::with_capacity(256));
    for it in 0..iters {
        next_fuzz_buf(rng, it, idx as u8, seeds, &mut buf);
        r.totals[idx] += 1;
        let ok = run_http_message_oracle::<M>(&buf, (it % stride == 0).then_some(it), false, |kind, msg| match kind {
            HttpOracleFailure::PrefixOob => r.fails[6] += 1,
            HttpOracleFailure::SecureMonotonic => r.fails[5] += 1,
            other => {
                let fi = match other {
                    HttpOracleFailure::Strict | HttpOracleFailure::Span | HttpOracleFailure::Ntex => idx,
                    HttpOracleFailure::Lazy => 2,
                    HttpOracleFailure::Framing => 10,
                    HttpOracleFailure::Resume => 3,
                    _ => unreachable!(),
                };
                log_capped(&mut r.fails[fi], &mut shown, 5, || format!("{msg} buf={:?}", String::from_utf8_lossy(&buf)));
            }
        });
        if ok {
            if !M::IS_RESPONSE {
                let mut mreq = marbhttp_header::span::Request::default();
                if marbhttp_header::span::parse_request(&buf, &mut mreq).is_ok()
                    && let Err(e) = verify_combinator_request_if_applicable(&buf, Some(&mreq))
                {
                    log_capped(&mut r.fails[0], &mut shown, 5, || format!("COMBINATOR-DIFF {e} buf={:?}", String::from_utf8_lossy(&buf)));
                }
            } else {
                let mut mresp = marbhttp_header::span::Response::default();
                if marbhttp_header::span::parse_response(&buf, &mut mresp).is_ok()
                    && let Err(e) = verify_combinator_response_if_applicable(&buf, Some(&mresp))
                {
                    log_capped(&mut r.fails[1], &mut shown, 5, || format!("COMBINATOR-DIFF-RESP {e} buf={:?}", String::from_utf8_lossy(&buf)));
                }
            }
        }
        r.agrees[idx] += usize::from(ok);
    }
}

fn run_oracle_loop(rng: &mut Rng, iters: usize, meta: (u8, usize, usize, &str), seeds: &[&[u8]], f: fn(&[u8]) -> Result<(), String>, r: &mut DiffFuzzReport) {
    let ((kind, tidx, fidx, tag), mut shown, mut buf) = (meta, 0usize, Vec::with_capacity(256));
    for it in 0..iters {
        next_fuzz_buf(rng, it, kind, seeds, &mut buf);
        r.totals[tidx] += 1;
        match f(&buf) {
            Ok(()) => r.agrees[tidx] += 1,
            Err(e) => log_capped(&mut r.fails[fidx], &mut shown, 5, || format!("{tag} {e} buf={buf:?}")),
        }
    }
}

fn run_difffuzz(req_n: usize, resp_n: usize, chk_n: usize, extra_n: usize, stride: usize) -> DiffFuzzReport {
    let seeds = all_oracle_seeds();
    let (mut rng, mut r) = (Rng(0x9E37_79B9_7F4A_7C15), DiffFuzzReport::default());
    if let Err(e) = verify_static_protocol_invariants() {
        log_capped(&mut r.fails[9], &mut 0, 1, || format!("STATIC-PROTO {e}"));
    }
    run_http::<RequestOracle>(&mut rng, req_n, stride, seeds[MODE_REQ], &mut r);
    run_http::<ResponseOracle>(&mut rng, resp_n, stride, seeds[MODE_RESP], &mut r);
    for (n, mode_idx, meta) in [
        (chk_n, MODE_CHUNKED, (2u8, 2usize, 4usize, "CHUNKED-DIFF")),
        (extra_n, MODE_RANGE, (3, 3, 7, "RANGE-DIFF")),
        (extra_n, MODE_H2, (4, 4, 8, "H2-INV-DIFF")),
        (extra_n, MODE_H3, (6, 5, 9, "H3-INV-DIFF")),
        (extra_n, MODE_BODY, (7, 6, 10, "BODY-FRAME-DIFF")),
        (extra_n, MODE_COND, (5, 7, 11, "COND-INV-DIFF")),
        (extra_n, MODE_URI, (8, 8, 12, "URI-INV-DIFF")),
        (extra_n, MODE_HMAP, (0, 9, 13, "HMAP-INV-DIFF")),
    ] {
        run_oracle_loop(&mut rng, n, meta, seeds[mode_idx], ORACLE_MODES[mode_idx].verify, &mut r);
    }
    r
}

fn main() -> ExitCode {
    let (iters, help) = parse_iters(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if help {
        println!("Usage: difffuzz [--iters <N>]\n\nOptions:\n  --iters <N>    Base fuzz iteration count (default: 10000).\n  -h, --help     Print this help message and exit.");
        return ExitCode::SUCCESS;
    }
    let (req_n, resp_n, chk_n, extra_n) = iters.map_or((10_000, 5_000, 5_000, 2_000), |n| (n, (n / 2).max(1), (n / 2).max(1), n));
    let r = run_difffuzz(req_n, resp_n, chk_n, extra_n, 5);
    let (a, t, f) = (r.agrees, r.totals, r.fails);
    println!(
        "req={}/{} resp={}/{} chunked={}/{} range={}/{} h2={}/{} h3={}/{} body={}/{} cond={}/{} uri={}/{} hmap={}/{} fails={f:?}",
        a[0], t[0], a[1], t[1], a[2], t[2], a[3], t[3], a[4], t[4], a[5], t[5], a[6], t[6], a[7], t[7], a[8], t[8], a[9], t[9]
    );
    r.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difffuzz_suite_and_report_flags() {
        let (rq, rs, ch, ex, st) = if cfg!(debug_assertions) { (80, 40, 40, 25, 4) } else { (3_000, 1_500, 1_500, 400, 3) };
        let r = run_difffuzz(rq, rs, ch, ex, st);
        assert_eq!((r.totals, r.agrees), ([rq, rs, ch, ex, ex, ex, ex, ex, ex, ex], [rq, rs, ch, ex, ex, ex, ex, ex, ex, ex]));
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
        let clean = DiffFuzzReport { totals: [10; 10], agrees: [10; 10], fails: [0; 14] };
        assert!(!clean.has_failures() && clean.exit_code() == ExitCode::SUCCESS);
        (0..14).for_each(|i| {
            let mut f = clean;
            f.fails[i] = 1;
            assert!(f.has_failures() && f.exit_code() == ExitCode::FAILURE);
        });
        assert_eq!((parse_iters(["--help"]).unwrap(), parse_iters(["--iters=50"]).unwrap()), ((None, true), (Some(50), false)));
        assert!(parse_iters(["--iters=0"]).is_err() && parse_iters(["--bad"]).is_err());
    }
}
