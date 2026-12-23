use std::process::ExitCode;

use bench::diff_oracle::{
    log_capped, verify_chunked_parity, HttpMessageOracle, ParseVerdict, RequestOracle,
    ResponseOracle,
};
use bench::DiffReport;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutate(rng: &mut Rng, base: &[u8], kind: u8) -> Vec<u8> {
    const HT: &[&[u8]] = &[b"\r\n", b"\r", b"\n", b"\x00", b":", b" ", b"\t", b";"];
    const CT: &[&[u8]] =
        &[b"\r\n", b"\r", b"\n", b";ext=1", b"0\r\n\r\n", b" ", b"\t", b"X-Tr: v\r\n"];
    const CODES: &[&[u8]] = &[b"100", b"200", b"204", b"304", b"400", b"404", b"503"];
    const METHODS: &[&[u8]] = &[b"GET", b"POST", b"FOO", b"DELETE", b"HEAD", b"XYZ"];
    let (mut v, toks, op) =
        (base.to_vec(), if kind == 2 { CT } else { HT }, rng.below(if kind == 2 { 6 } else { 7 }));
    match op {
        0 if !v.is_empty() => {
            let i = rng.below(v.len());
            v.remove(i);
        }
        1 if !v.is_empty() => {
            let i = rng.below(v.len());
            v[i] = rng.next() as u8;
        }
        2 => {
            let (m, i) = (toks[rng.below(toks.len())], rng.below(v.len() + 1));
            v.splice(i..i, m.iter().copied());
        }
        3 => {
            let i = rng.below(v.len() + 1);
            v.insert(i, rng.next() as u8);
        }
        4 if kind == 2 && !v.is_empty() => {
            let n = rng.below(v.len());
            v.truncate(n);
        }
        5 if kind == 2 => v.extend_from_slice(b"GET /next HTTP/1.1\r\n"),
        4 | 5 if kind != 2 => {
            let mut ls: Vec<&[u8]> = v.split(|&b| b == b'\n').collect();
            if ls.len() > 3 {
                let idx = 1 + rng.below(ls.len() - 2);
                if op == 4 {
                    ls.remove(idx);
                } else {
                    let cp = ls[idx];
                    ls.insert(idx, cp);
                }
                v = ls.join(&b'\n');
            }
        }
        6 if kind == 1 && v.len() >= 12 && v.starts_with(b"HTTP/1.") => {
            v[9..12].copy_from_slice(CODES[rng.below(CODES.len())])
        }
        6 if kind == 0 => {
            if let Some(sp) = v.iter().position(|&b| b == b' ') {
                v = [METHODS[rng.below(METHODS.len())], &v[sp..]].concat();
            }
        }
        _ => {}
    }
    v
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DiffFuzzReport {
    totals: [usize; 3],
    agrees: [usize; 3],
    fails: [usize; 7], // req, resp, lazy, resume, chunked, secure_mono, bad_consumed
}
impl DiffReport for DiffFuzzReport {
    fn has_failures(&self) -> bool {
        self.fails.iter().any(|&c| c > 0)
    }
}

fn run_http<M: HttpMessageOracle>(
    rng: &mut Rng,
    iters: usize,
    stride: usize,
    seeds: &[&[u8]],
    r: &mut DiffFuzzReport,
) {
    let (mut shown, idx) = (0usize, usize::from(M::IS_RESPONSE));
    for it in 0..iters {
        let mut buf = seeds[rng.below(seeds.len())].to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate(rng, &buf, idx as u8);
        }
        r.totals[idx] += 1;
        let (st, hp, sp, nx) = (
            M::parse_strict(&buf),
            M::parse_httparse(&buf),
            M::parse_span(&buf),
            M::parse_ntex(&buf),
        );
        let mut ok = true;
        macro_rules! fail {
            ($fi:expr, $($a:tt)+) => {{ ok = false; log_capped(&mut r.fails[$fi], &mut shown, 5, || format!("{}-{} buf={:?}", M::TAG, format!($($a)+), String::from_utf8_lossy(&buf))); }};
        }
        if st != hp {
            fail!(idx, "STRICT-DIFF strict={st:?} hp={hp:?}");
        }
        match (&sp, &hp) {
            (Ok(s), ParseVerdict::Complete(h)) => {
                if let Err(e) = M::span_matches_httparse(s, h) {
                    fail!(idx, "SPAN-DIFF {e}");
                }
            }
            (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {}
            _ => fail!(idx, "SPAN-VERDICT-DIFF span={sp:?} hp={hp:?}"),
        }
        if let (Ok(s), ParseVerdict::Complete(n)) = (&sp, &nx) {
            if let Err(e) = M::matches_ntex(s, n) {
                fail!(idx, "NTEX-DIFF {e}");
            }
        }
        if let Ok(s) = &sp {
            if s.consumed > buf.len() || M::parse_span(&buf[..s.consumed]).as_ref() != Ok(s) {
                r.fails[6] += 1;
                ok = false;
            }
            if let Err(e) = M::verify_lazy(&buf, s) {
                fail!(2, "LAZY-DIFF {e}");
            }
        } else if M::lazy_consumed(&buf).is_some_and(|n| n > buf.len()) {
            r.fails[6] += 1;
            ok = false;
        }
        if !M::secure_monotonic_ok(&buf, &sp) {
            r.fails[5] += 1;
            ok = false;
        }
        if it % stride == 0 {
            if let Err(e) = M::verify_resume(&buf, it) {
                fail!(3, "RESUME-DIFF {e}");
            }
        }
        if ok {
            r.agrees[idx] += 1;
        }
    }
}

fn run_difffuzz(req_n: usize, resp_n: usize, chk_n: usize, stride: usize) -> DiffFuzzReport {
    const REQ: &[&[u8]] = &[
        b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n",
        b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html\r\nCookie: name=wookie\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Bad: v\r\n\r\n",
    ];
    const RESP: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n",
        b"HTTP/1.0 404 Not Found\r\nServer: mh\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 200 \r\nTransfer-Encoding: chunked\r\nX-Trace: 123\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 10\r\n\r\n",
    ];
    const CHK: &[&[u8]] = &[
        b"0\r\n\r\n",
        b"5\r\nhello\r\n0\r\n\r\n",
        b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        b"a\r\n0123456789\r\n0\r\nX-Checksum: abc123\r\nX-Sig: def456\r\n\r\n",
        b"3\r\nabc\r\n0\r\nContent-Length: 3\r\n\r\n",
        b"2\r\nhi\r\n0\r\nX_Under: val\r\n\r\n",
    ];
    let (mut rng, mut r, mut shown) = (Rng(0x9E37_79B9_7F4A_7C15), DiffFuzzReport::default(), 0);
    run_http::<RequestOracle>(&mut rng, req_n, stride, REQ, &mut r);
    run_http::<ResponseOracle>(&mut rng, resp_n, stride, RESP, &mut r);
    for _ in 0..chk_n {
        let mut buf = CHK[rng.below(CHK.len())].to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate(&mut rng, &buf, 2);
        }
        r.totals[2] += 1;
        match verify_chunked_parity(&buf) {
            Ok(()) => r.agrees[2] += 1,
            Err(e) => log_capped(&mut r.fails[4], &mut shown, 5, || {
                format!("CHUNKED-DIFF {e} buf={:?}", String::from_utf8_lossy(&buf))
            }),
        }
    }
    r
}

fn main() -> ExitCode {
    let r = run_difffuzz(10_000, 5_000, 5_000, 5);
    let (a, t, f) = (r.agrees, r.totals, r.fails);
    println!("req={}/{} resp={}/{} chunked={}/{} req_diff={} resp_diff={} lazy_diff={} resume_diff={} chunked_diff={} secure_mono={} bad_consumed={}",
        a[0], t[0], a[1], t[1], a[2], t[2], f[0], f[1], f[2], f[3], f[4], f[5], f[6]);
    r.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn difffuzz_suite_has_zero_failures() {
        let r = run_difffuzz(3_000, 1_500, 1_500, 3);
        assert_eq!((r.totals, r.agrees), ([3_000, 1_500, 1_500], [3_000, 1_500, 1_500]));
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
    }
    #[test]
    fn difffuzz_report_flags_nonzero_failure_counters() {
        let clean = DiffFuzzReport { totals: [10; 3], agrees: [10; 3], fails: [0; 7] };
        assert!(!clean.has_failures() && clean.exit_code() == ExitCode::SUCCESS);
        for i in 0..7 {
            let mut f = clean;
            f.fails[i] = 1;
            assert!(f.has_failures() && f.exit_code() == ExitCode::FAILURE);
        }
    }
}
