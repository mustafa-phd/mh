// http-garden-style differential fuzz across marbhttp-header (strict, span,
// lazy, resumable, secure), marbhttp-body (eager, pull, in-place, unified),
// marbhttp-body-secure, httparse, ntex-httparse, and an independent RFC 9112
// chunked body reference oracle.

use std::process::ExitCode;

use bench::diff_oracle::{
    log_capped, verify_chunked_parity, HttpMessageOracle, ParseVerdict, RequestOracle,
    ResponseOracle,
};
use bench::DiffReport;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % (n as u64)) as usize
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

fn mutate_common(rng: &mut Rng, v: &mut Vec<u8>, op: usize, tokens: &[&[u8]]) -> bool {
    match op {
        0 if !v.is_empty() => {
            let i = rng.below(v.len());
            v.remove(i);
            true
        }
        1 if !v.is_empty() => {
            let i = rng.below(v.len());
            v[i] = rng.byte();
            true
        }
        2 => {
            let m = tokens[rng.below(tokens.len())];
            let i = rng.below(v.len() + 1);
            v.splice(i..i, m.iter().copied());
            true
        }
        3 => {
            let i = rng.below(v.len() + 1);
            v.insert(i, rng.byte());
            true
        }
        0 | 1 => true,
        _ => false,
    }
}

fn mutate_http_head(rng: &mut Rng, base: &[u8], is_response: bool) -> Vec<u8> {
    const TOKENS: &[&[u8]] = &[b"\r\n", b"\r", b"\n", b"\x00", b":", b" ", b"\t", b";"];
    let mut v = base.to_vec();
    let op = rng.below(7);
    if mutate_common(rng, &mut v, op, TOKENS) {
        return v;
    }
    match op {
        4 => {
            let mut lines: Vec<&[u8]> = v.split(|b| *b == b'\n').collect();
            if lines.len() > 3 {
                lines.remove(1 + rng.below(lines.len() - 2));
                v = lines.join(&b'\n');
            }
        }
        5 => {
            let lines: Vec<&[u8]> = v.split(|b| *b == b'\n').collect();
            if lines.len() > 3 {
                let dup = 1 + rng.below(lines.len() - 2);
                let mut out = Vec::new();
                for (j, l) in lines.iter().enumerate() {
                    for _ in 0..=usize::from(j == dup) {
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                }
                v = out;
            }
        }
        _ if is_response => {
            const CODES: &[&[u8]] = &[b"100", b"200", b"204", b"304", b"400", b"404", b"503"];
            if v.len() >= 12 && v.starts_with(b"HTTP/1.") {
                v[9..12].copy_from_slice(CODES[rng.below(CODES.len())]);
            }
        }
        _ => {
            const METHODS: &[&[u8]] = &[b"GET", b"POST", b"FOO", b"DELETE", b"HEAD", b"XYZ"];
            if let Some(sp) = v.iter().position(|b| *b == b' ') {
                let mut out = METHODS[rng.below(METHODS.len())].to_vec();
                out.extend_from_slice(&v[sp..]);
                v = out;
            }
        }
    }
    v
}

fn mutate_chunked(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    const TOKENS: &[&[u8]] = &[b"\r\n", b"\r", b"\n", b";ext=1", b"0\r\n\r\n", b" ", b"\t", b"X-Tr: v\r\n"];
    let mut v = base.to_vec();
    let op = rng.below(6);
    if mutate_common(rng, &mut v, op, TOKENS) {
        return v;
    }
    match op {
        4 if !v.is_empty() => {
            let new_len = rng.below(v.len());
            v.truncate(new_len);
        }
        5 => v.extend_from_slice(b"GET /next HTTP/1.1\r\n"),
        _ => {}
    }
    v
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DiffFuzzReport {
    request_total: usize,
    request_agree: usize,
    response_total: usize,
    response_agree: usize,
    chunked_total: usize,
    chunked_agree: usize,
    request_oracle_diff: usize,
    response_oracle_diff: usize,
    lazy_diff: usize,
    resume_diff: usize,
    chunked_diff: usize,
    secure_complete_but_normal_not: usize,
    bad_consumed: usize,
}

impl DiffReport for DiffFuzzReport {
    fn has_failures(&self) -> bool {
        self.request_oracle_diff > 0
            || self.response_oracle_diff > 0
            || self.lazy_diff > 0
            || self.resume_diff > 0
            || self.chunked_diff > 0
            || self.secure_complete_but_normal_not > 0
            || self.bad_consumed > 0
    }
}

fn run_http_suite<M: HttpMessageOracle>(
    rng: &mut Rng,
    iterations: usize,
    resume_stride: usize,
    seeds: &[&[u8]],
    report: &mut DiffFuzzReport,
) {
    let mut shown = 0usize;
    let (mut total, mut agree, mut oracle_diff) = (0usize, 0usize, 0usize);

    for iter in 0..iterations {
        let mut buf = seeds[rng.below(seeds.len())].to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate_http_head(rng, &buf, M::IS_RESPONSE);
        }
        total += 1;

        let strict = M::parse_strict(&buf);
        let hp = M::parse_httparse(&buf);
        let span_res = M::parse_span(&buf);
        let ntex = M::parse_ntex(&buf);
        let mut ok_iter = true;

        if strict != hp {
            ok_iter = false;
            log_capped(&mut oracle_diff, &mut shown, 5, || {
                format!("{}-STRICT-DIFF strict={strict:?} hp={hp:?} buf={:?}", M::TAG, String::from_utf8_lossy(&buf))
            });
        }
        match (&span_res, &hp) {
            (Ok(s), ParseVerdict::Complete(h)) => {
                if let Err(err) = M::span_matches_httparse(s, h) {
                    ok_iter = false;
                    log_capped(&mut oracle_diff, &mut shown, 5, || {
                        format!("{}-SPAN-DIFF {err} buf={:?}", M::TAG, String::from_utf8_lossy(&buf))
                    });
                }
            }
            (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {}
            _ => {
                ok_iter = false;
                log_capped(&mut oracle_diff, &mut shown, 5, || {
                    format!("{}-SPAN-VERDICT-DIFF span={span_res:?} hp={hp:?} buf={:?}", M::TAG, String::from_utf8_lossy(&buf))
                });
            }
        }
        if let (Ok(s), ParseVerdict::Complete(n)) = (&span_res, &ntex) {
            if let Err(err) = M::matches_ntex(s, n) {
                ok_iter = false;
                log_capped(&mut oracle_diff, &mut shown, 5, || {
                    format!("{}-NTEX-DIFF {err} buf={:?}", M::TAG, String::from_utf8_lossy(&buf))
                });
            }
        }
        if let Ok(s) = &span_res {
            let consumed = M::consumed(s);
            if consumed > buf.len() || M::parse_span(&buf[..consumed]).as_ref() != Ok(s) {
                report.bad_consumed += 1;
                ok_iter = false;
            }
            if let Err(err) = M::verify_lazy(&buf, s) {
                ok_iter = false;
                log_capped(&mut report.lazy_diff, &mut shown, 5, || {
                    format!("{}-LAZY-DIFF {err} buf={:?}", M::TAG, String::from_utf8_lossy(&buf))
                });
            }
        } else if M::lazy_consumed(&buf).is_some_and(|n| n > buf.len()) {
            report.bad_consumed += 1;
            ok_iter = false;
        }
        if !M::secure_monotonic_ok(&buf, &span_res) {
            report.secure_complete_but_normal_not += 1;
            ok_iter = false;
        }
        if iter % resume_stride == 0 {
            if let Err(err) = M::verify_resume(&buf, iter) {
                ok_iter = false;
                log_capped(&mut report.resume_diff, &mut shown, 5, || {
                    format!("{}-RESUME-DIFF {err} buf={:?}", M::TAG, String::from_utf8_lossy(&buf))
                });
            }
        }
        if ok_iter {
            agree += 1;
        }
    }

    if M::IS_RESPONSE {
        report.response_total += total;
        report.response_agree += agree;
        report.response_oracle_diff += oracle_diff;
    } else {
        report.request_total += total;
        report.request_agree += agree;
        report.request_oracle_diff += oracle_diff;
    }
}

fn run_difffuzz(
    req_iters: usize,
    resp_iters: usize,
    chunked_iters: usize,
    resume_stride: usize,
) -> DiffFuzzReport {
    const REQ_SEEDS: &[&[u8]] = &[
        b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n",
        b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html\r\nCookie: name=wookie\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Bad: v\r\n\r\n",
    ];
    const RESP_SEEDS: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n",
        b"HTTP/1.0 404 Not Found\r\nServer: mh\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 200 \r\nTransfer-Encoding: chunked\r\nX-Trace: 123\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 10\r\n\r\n",
    ];
    const CHUNKED_SEEDS: &[&[u8]] = &[
        b"0\r\n\r\n",
        b"5\r\nhello\r\n0\r\n\r\n",
        b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        b"a\r\n0123456789\r\n0\r\nX-Checksum: abc123\r\nX-Sig: def456\r\n\r\n",
        b"3\r\nabc\r\n0\r\nContent-Length: 3\r\n\r\n",
        b"2\r\nhi\r\n0\r\nX_Under: val\r\n\r\n",
    ];

    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut report = DiffFuzzReport::default();
    run_http_suite::<RequestOracle>(&mut rng, req_iters, resume_stride, REQ_SEEDS, &mut report);
    run_http_suite::<ResponseOracle>(&mut rng, resp_iters, resume_stride, RESP_SEEDS, &mut report);

    let mut shown = 0usize;
    for _ in 0..chunked_iters {
        let mut buf = CHUNKED_SEEDS[rng.below(CHUNKED_SEEDS.len())].to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate_chunked(&mut rng, &buf);
        }
        report.chunked_total += 1;
        match verify_chunked_parity(&buf) {
            Ok(()) => report.chunked_agree += 1,
            Err(err) => log_capped(&mut report.chunked_diff, &mut shown, 5, || {
                format!("CHUNKED-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf))
            }),
        }
    }
    report
}

fn main() -> ExitCode {
    let report = run_difffuzz(10_000, 5_000, 5_000, 5);
    println!(
        "req={}/{} resp={}/{} chunked={}/{} req_diff={} resp_diff={} lazy_diff={} resume_diff={} chunked_diff={} secure_mono={} bad_consumed={}",
        report.request_agree, report.request_total,
        report.response_agree, report.response_total,
        report.chunked_agree, report.chunked_total,
        report.request_oracle_diff, report.response_oracle_diff,
        report.lazy_diff, report.resume_diff, report.chunked_diff,
        report.secure_complete_but_normal_not, report.bad_consumed
    );
    report.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difffuzz_suite_has_zero_failures() {
        let report = run_difffuzz(3_000, 1_500, 1_500, 3);
        assert_eq!(report.request_total, 3_000);
        assert_eq!(report.request_agree, 3_000);
        assert_eq!(report.response_total, 1_500);
        assert_eq!(report.response_agree, 1_500);
        assert_eq!(report.chunked_total, 1_500);
        assert_eq!(report.chunked_agree, 1_500);
        assert!(
            !report.has_failures(),
            "unexpected difffuzz failures: {report:?}"
        );
        assert_eq!(report.exit_code(), ExitCode::SUCCESS);
    }

    #[test]
    fn difffuzz_report_flags_nonzero_failure_counters() {
        let clean = DiffFuzzReport {
            request_total: 10,
            request_agree: 10,
            response_total: 10,
            response_agree: 10,
            chunked_total: 10,
            chunked_agree: 10,
            ..DiffFuzzReport::default()
        };
        assert!(!clean.has_failures());
        assert_eq!(clean.exit_code(), ExitCode::SUCCESS);

        for failing in [
            DiffFuzzReport { request_oracle_diff: 1, ..clean },
            DiffFuzzReport { response_oracle_diff: 1, ..clean },
            DiffFuzzReport { lazy_diff: 1, ..clean },
            DiffFuzzReport { resume_diff: 1, ..clean },
            DiffFuzzReport { chunked_diff: 1, ..clean },
            DiffFuzzReport { secure_complete_but_normal_not: 1, ..clean },
            DiffFuzzReport { bad_consumed: 1, ..clean },
        ] {
            assert!(failing.has_failures(), "expected failure for {failing:?}");
            assert_eq!(failing.exit_code(), ExitCode::FAILURE);
        }
    }
}
