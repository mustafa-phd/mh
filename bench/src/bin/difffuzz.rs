use std::process::ExitCode;

use bench::diff_oracle::{
    log_capped, verify_body_framing_parity, verify_chunked_parity, verify_cond_invariants, verify_h2_invariants, verify_h3_invariants, verify_range_parity, verify_request_framing_parity, verify_response_framing_parity,
    verify_uri_invariants, HttpMessageOracle, ParseVerdict, RequestOracle, ResponseOracle,
};
use bench::{die_arg, items, DiffReport};

items! {
    struct Rng(u64);
    impl Rng { fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 } fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize } }
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)] struct DiffFuzzReport { totals: [usize; 9], agrees: [usize; 9], fails: [usize; 13] }
    impl DiffReport for DiffFuzzReport { fn has_failures(&self) -> bool { self.fails.iter().any(|&c| c > 0) } }
    fn mutate(rng: &mut Rng, base: &[u8], kind: u8) -> Vec<u8> {
        const HT: &[&[u8]] = &[b"\r\n", b"\r", b"\n", b"\x00", b":", b" ", b"\t", b";"];
        const CT: &[&[u8]] = &[b"\r\n", b"\r", b"\n", b";ext=1", b"0\r\n\r\n", b" ", b"\t", b"X-Tr: v\r\n"];
        const RT: &[&[u8]] = &[b"bytes=", b",", b"-", b"0", b"99999", b" ", b"\t", b"18446744073709551615"];
        const BT: &[&[u8]] = &[b"\x00", b"\x20", b"\x3f\xe1\x1f", b"\x40\x40", b"\x80", b"\x82", b"\xc0\x00", b"\xff\xff"];
        const KDT: &[&[u8]] = &[b" GMT", b"W/", b"\"", b", ", b"max-age=60", b"no-cache", b"*", b" "];
        const CODES: &[&[u8]] = &[b"100", b"200", b"204", b"304", b"400", b"404", b"503"];
        const METHODS: &[&[u8]] = &[b"GET", b"POST", b"FOO", b"DELETE", b"HEAD", b"XYZ"];
        let (mut v, toks, op) = (base.to_vec(), match kind { 2 => CT, 3 => RT, 4 => BT, 5 => KDT, _ => HT }, rng.below(7));
        match op {
            0 if !v.is_empty() => _ = v.remove(rng.below(v.len())),
            1 if !v.is_empty() => { let i = rng.below(v.len()); v[i] = rng.next() as u8; }
            2 => { let (m, i) = (toks[rng.below(toks.len())], rng.below(v.len() + 1)); v.splice(i..i, m.iter().copied()); }
            3 => { let i = rng.below(v.len() + 1); v.insert(i, rng.next() as u8); }
            4 if kind >= 2 && !v.is_empty() => v.truncate(rng.below(v.len())),
            5 if kind == 2 => v.extend_from_slice(b"GET /next HTTP/1.1\r\n"),
            5 if kind >= 3 => v.push(rng.next() as u8),
            6 if kind >= 4 && !v.is_empty() => { let i = rng.below(v.len()); v[i] ^= 1u8 << (rng.next() & 7); }
            4 | 5 if kind < 2 => { let mut ls: Vec<&[u8]> = v.split(|&b| b == b'\n').collect(); if ls.len() > 3 { let idx = 1 + rng.below(ls.len() - 2); if op == 4 { ls.remove(idx); } else { ls.insert(idx, ls[idx]); } v = ls.join(&b'\n'); } }
            6 if kind == 1 && v.len() >= 12 && v.starts_with(b"HTTP/1.") => v[9..12].copy_from_slice(CODES[rng.below(CODES.len())]),
            6 if kind == 0 => if let Some(sp) = v.iter().position(|&b| b == b' ') { v = [METHODS[rng.below(METHODS.len())], &v[sp..]].concat(); },
            _ => {}
        }
        v
    }
    fn run_http<M: HttpMessageOracle>(rng: &mut Rng, iters: usize, stride: usize, seeds: &[&[u8]], r: &mut DiffFuzzReport) {
        let (mut shown, idx) = (0usize, usize::from(M::IS_RESPONSE));
        for it in 0..iters {
            let mut buf = seeds[rng.below(seeds.len())].to_vec();
            (0..1 + rng.below(3)).for_each(|_| buf = mutate(rng, &buf, idx as u8));
            r.totals[idx] += 1;
            let ((st, hp, sp, nx), mut ok) = ((M::parse_strict(&buf), M::parse_httparse(&buf), M::parse_span(&buf), M::parse_ntex(&buf)), true);
            macro_rules! fail { ($fi:expr, $($a:tt)+) => {{ ok = false; log_capped(&mut r.fails[$fi], &mut shown, 5, || format!("{}-{} buf={:?}", M::TAG, format!($($a)+), String::from_utf8_lossy(&buf))); }}; }
            if st != hp { fail!(idx, "STRICT-DIFF strict={st:?} hp={hp:?}"); }
            match (&sp, &hp) { (Ok(s), ParseVerdict::Complete(h)) => if let Err(e) = M::span_matches_httparse(s, h) { fail!(idx, "SPAN-DIFF {e}"); }, (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {} _ => fail!(idx, "SPAN-VERDICT-DIFF span={sp:?} hp={hp:?}") }
            if let (Ok(s), ParseVerdict::Complete(n)) = (&sp, &nx) { if let Err(e) = M::matches_ntex(s, n) { fail!(idx, "NTEX-DIFF {e}"); } }
            if let Ok(s) = &sp {
                if s.consumed > buf.len() || M::parse_span(&buf[..s.consumed]).as_ref() != Ok(s) { (r.fails[6], ok) = (r.fails[6] + 1, false); }
                if let Err(e) = M::verify_lazy(&buf, s) { fail!(2, "LAZY-DIFF {e}"); }
            } else if M::lazy_consumed(&buf).is_some_and(|n| n > buf.len()) { (r.fails[6], ok) = (r.fails[6] + 1, false); }
            if !M::secure_monotonic_ok(&buf, &sp) { (r.fails[5], ok) = (r.fails[5] + 1, false); }
            let fr = if M::IS_RESPONSE { verify_response_framing_parity(&buf) } else { verify_request_framing_parity(&buf) };
            if let Err(e) = fr { fail!(10, "FRAMING-DIFF {e}"); }
            if it % stride == 0 { if let Err(e) = M::verify_resume(&buf, it) { fail!(3, "RESUME-DIFF {e}"); } }
            r.agrees[idx] += usize::from(ok);
        }
    }
    fn run_oracle_loop(rng: &mut Rng, iters: usize, meta: (u8, usize, usize, &str), seeds: &[&[u8]], f: fn(&[u8]) -> Result<(), String>, r: &mut DiffFuzzReport) {
        let (kind, tidx, fidx, tag) = meta;
        let mut shown = 0usize;
        for _ in 0..iters {
            let mut buf = seeds[rng.below(seeds.len())].to_vec();
            (0..1 + rng.below(3)).for_each(|_| buf = mutate(rng, &buf, kind));
            r.totals[tidx] += 1;
            match f(&buf) { Ok(()) => r.agrees[tidx] += 1, Err(e) => log_capped(&mut r.fails[fidx], &mut shown, 5, || format!("{tag} {e} buf={buf:?}")) }
        }
    }
    fn run_difffuzz(req_n: usize, resp_n: usize, chk_n: usize, extra_n: usize, stride: usize) -> DiffFuzzReport {
        let req: Vec<&[u8]> = b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n|GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n|GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html\r\nCookie: name=wookie\r\n\r\n|POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n|POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n|POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nX_Bad: v\r\n\r\n".split(|&b| b == b'|').collect();
        let resp: Vec<&[u8]> = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n|HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n|HTTP/1.0 404 Not Found\r\nServer: mh\r\nConnection: close\r\n\r\n|HTTP/1.1 200 \r\nTransfer-Encoding: chunked\r\nX-Trace: 123\r\n\r\n|HTTP/1.1 100 Continue\r\n\r\n|HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 10\r\n\r\n".split(|&b| b == b'|').collect();
        let chk: Vec<&[u8]> = b"0\r\n\r\n|5\r\nhello\r\n0\r\n\r\n|4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n|a\r\n0123456789\r\n0\r\nX-Checksum: abc123\r\nX-Sig: def456\r\n\r\n|3\r\nabc\r\n0\r\nContent-Length: 3\r\n\r\n|2\r\nhi\r\n0\r\nX_Under: val\r\n\r\n".split(|&b| b == b'|').collect();
        let rng_s: Vec<&[u8]> = b"bytes=0-499|bytes=500-999, 1000-1499|bytes=-500|bytes=9500-|bytes=0-0, -1|BYTES=10-20, 30-|bytes=99999-100000|bytes=10-5|items=0-5|bytes 0-499/1234|bytes */1234|\"etag-v1\"".split(|&b| b == b'|').collect();
        let cond_s: Vec<&[u8]> = b"Wed, 21 Oct 2015 07:28:00 GMT|Sunday, 06-Nov-94 08:49:37 GMT|Sun Nov  6 08:49:37 1994|\"v1\"|W/\"v1\"|\"a\", W/\"b\", \"c\"|*|public, max-age=3600, stale-while-revalidate=60|no-cache, no-store, max-stale=10, must-revalidate, immutable|private=\"Set-Cookie\", s-maxage=120, min-fresh=5".split(|&b| b == b'|').collect();
        let h2_s: &[&[u8]] = &[
            b"\x00\x00\x05\x00\x01\x00\x00\x00\x01hello",
            b"\x00\x00\x06\x01\x04\x00\x00\x00\x01\x82\x87\x84\x85\x88\x90",
            b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x80",
            b"\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678",
            b"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x01\x00\x00",
            b"\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00",
            b"\x00\x00\x07\x10\x00\x00\x00\x00\x00\x00\x00\x00\x01u=1",
            b"\x82\x87\x84\x41\x07api.com",
            b"\x88\x5f\x10application/json",
            b"\x3f\xe1\x1f\x40\x07x-trace\x05dyn-1\xbe",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ];
        let h3_s: &[&[u8]] = &[
            b"\x00\x05hello",
            b"\x01\x04\x00\x00\xd1\xd7",
            b"\x04\x02\x06\x40\x40",
            b"\x07\x01\x04",
            b"\x21\x04test",
            b"\x80\x0f\x07\x00\x04\x00u=0",
            b"\x00hello-dgram",
            b"\x00\x00\xd1\xd7\xc1\x5f\x07example",
            b"\x00\x00\xd9\x5f\x04json",
            b"\x3f\xe1\x1f\xc0\x07api.com\x47x-qpack\x05dyn-1",
            b"\x02\x00\x80\x81",
            b"\x40\x40\x01\x02\x03\x04\x05\x06\x07\x08\x00\x01",
            b"\xc1\x00\x00\x00\x01\x08\x01\x02\x03\x04\x05\x06\x07\x08\x04\xaa\xbb\xcc\xdd\x00\x40\x40",
        ];
        let body_s: &[&[u8]] = &[b"", b"hello", b"0123456789abcdef0123456789abcdef", b"\x00\r\n\xffbinary\r\nbody"];
        let uri_s: Vec<&[u8]> = b"/v1/items?a=1&b=2&empty=&flag|https://api.example.com:8443/path?k=v|http://[::1]:8080/x|example.com:443|[2001:db8::1]:443|127.0.0.1:80|*".split(|&b| b == b'|').collect();
        let (mut rng, mut r) = (Rng(0x9E37_79B9_7F4A_7C15), DiffFuzzReport::default());
        run_http::<RequestOracle>(&mut rng, req_n, stride, &req, &mut r); run_http::<ResponseOracle>(&mut rng, resp_n, stride, &resp, &mut r);
        run_oracle_loop(&mut rng, chk_n, (2, 2, 4, "CHUNKED-DIFF"), &chk, verify_chunked_parity, &mut r);
        run_oracle_loop(&mut rng, extra_n, (3, 3, 7, "RANGE-DIFF"), &rng_s, verify_range_parity, &mut r);
        run_oracle_loop(&mut rng, extra_n, (4, 4, 8, "H2-INV-DIFF"), h2_s, verify_h2_invariants, &mut r);
        run_oracle_loop(&mut rng, extra_n, (4, 5, 9, "H3-INV-DIFF"), h3_s, verify_h3_invariants, &mut r);
        run_oracle_loop(&mut rng, extra_n, (4, 6, 10, "BODY-FRAME-DIFF"), body_s, verify_body_framing_parity, &mut r);
        run_oracle_loop(&mut rng, extra_n, (5, 7, 11, "COND-INV-DIFF"), &cond_s, verify_cond_invariants, &mut r);
        run_oracle_loop(&mut rng, extra_n, (5, 8, 12, "URI-INV-DIFF"), &uri_s, verify_uri_invariants, &mut r);
        r
    }
    fn parse_iters<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<(Option<usize>, bool), String> {
        let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
        let (mut iters, mut help, mut i) = (None, false, 0);
        while i < args.len() {
            let a = args[i].as_str();
            if a == "-h" || a == "--help" { help = true; i += 1; continue; }
            let val = if a == "--iters" { i += 1; args.get(i).map(String::as_str).ok_or("--iters requires a value")? }
            else if let Some(v) = a.strip_prefix("--iters=") { v }
            else { return Err(format!("unknown argument '{a}'")); };
            iters = Some(val.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(|| format!("--iters expects a positive integer, got '{val}'"))?);
            i += 1;
        }
        Ok((iters, help))
    }
    fn main() -> ExitCode {
        let (iters, help) = parse_iters(std::env::args().skip(1)).unwrap_or_else(die_arg);
        if help { println!("Usage: difffuzz [--iters <N>]\n\nOptions:\n  --iters <N>    Base fuzz iteration count (default: 10000).\n  -h, --help     Print this help message and exit."); return ExitCode::SUCCESS; }
        let (req_n, resp_n, chk_n, extra_n) = iters.map_or((10_000, 5_000, 5_000, 2_000), |n| (n, (n / 2).max(1), (n / 2).max(1), n));
        let r = run_difffuzz(req_n, resp_n, chk_n, extra_n, 5);
        let (a, t, f) = (r.agrees, r.totals, r.fails);
        println!("req={}/{} resp={}/{} chunked={}/{} range={}/{} h2={}/{} h3={}/{} body={}/{} cond={}/{} uri={}/{} fails={f:?}", a[0], t[0], a[1], t[1], a[2], t[2], a[3], t[3], a[4], t[4], a[5], t[5], a[6], t[6], a[7], t[7], a[8], t[8]);
        r.exit_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    items! {
        #[test] fn difffuzz_suite_and_report_flags() {
            let (rq, rs, ch, ex, st) = if cfg!(debug_assertions) { (600, 300, 300, 150, 4) } else { (3_000, 1_500, 1_500, 400, 3) };
            let r = run_difffuzz(rq, rs, ch, ex, st);
            assert_eq!((r.totals, r.agrees), ([rq, rs, ch, ex, ex, ex, ex, ex, ex], [rq, rs, ch, ex, ex, ex, ex, ex, ex]));
            assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
            let clean = DiffFuzzReport { totals: [10; 9], agrees: [10; 9], fails: [0; 13] };
            assert!(!clean.has_failures() && clean.exit_code() == ExitCode::SUCCESS);
            (0..13).for_each(|i| { let mut f = clean; f.fails[i] = 1; assert!(f.has_failures() && f.exit_code() == ExitCode::FAILURE); });
            assert_eq!(parse_iters(["--help"]).unwrap(), (None, true));
            assert_eq!(parse_iters(["--iters=50"]).unwrap(), (Some(50), false));
            assert!(parse_iters(["--iters=0"]).is_err() && parse_iters(["--bad"]).is_err());
        }
    }
}
