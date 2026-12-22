// http-garden-style differential fuzz across marbhttp-header (strict, span,
// lazy, resumable, secure), marbhttp-body (eager, pull, in-place, unified),
// marbhttp-body-secure, httparse, ntex-httparse, and an independent RFC 9112
// chunked body reference oracle.

use std::process::ExitCode;

use bench::diff_oracle::{
    parse_httparse_request, parse_httparse_response, parse_ntex_request, parse_ntex_response,
    parse_span_marb_request, parse_span_marb_response, parse_strict_marb_request,
    parse_strict_marb_response, request_matches_ntex, response_matches_ntex,
    response_span_matches_httparse, verify_chunked_parity, verify_lazy_against_span,
    verify_request_resume_parity, verify_response_resume_parity, ParseVerdict,
};
use bench::DiffReport;
use marbhttp_header::{lazy, span};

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
        3 => {
            let i = rng.below(v.len() + 1);
            v.insert(i, rng.byte());
        }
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
                    out.extend_from_slice(l);
                    out.push(b'\n');
                    if j == dup {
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
        3 if !v.is_empty() => {
            let new_len = rng.below(v.len());
            v.truncate(new_len);
        }
        4 => v.extend_from_slice(b"GET /next HTTP/1.1\r\n"),
        3 => {}
        _ => {
            let i = rng.below(v.len() + 1);
            v.insert(i, rng.byte());
        }
    }
    v
}

fn record_diff(counter: &mut usize, ok: &mut bool, shown: &mut usize, msg: impl FnOnce() -> String) {
    *counter += 1;
    *ok = false;
    if *shown < 5 {
        *shown += 1;
        println!("{}", msg());
    }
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

fn run_request_suite(
    rng: &mut Rng,
    iterations: usize,
    resume_stride: usize,
    report: &mut DiffFuzzReport,
) {
    let seeds: &[&[u8]] = &[
        b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n",
        b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html\r\nCookie: name=wookie\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Bad: v\r\n\r\n",
    ];
    let mut shown = 0usize;

    for iter in 0..iterations {
        let mut buf = seeds[rng.below(seeds.len())].to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate_http_head(rng, &buf, false);
        }
        report.request_total += 1;

        let strict = parse_strict_marb_request(&buf);
        let hp = parse_httparse_request(&buf);
        let span_res = parse_span_marb_request(&buf);
        let ntex = parse_ntex_request(&buf);
        let mut sec_out = span::Request::default();
        let sec = span::parse_request_secure_default(&buf, &mut sec_out);
        let mut ok_iter = true;

        // 1. Strict marbhttp-header vs httparse
        if strict != hp {
            record_diff(&mut report.request_oracle_diff, &mut ok_iter, &mut shown, || {
                format!("REQ-STRICT-DIFF strict={strict:?} hp={hp:?} buf={:?}", String::from_utf8_lossy(&buf))
            });
        }
        // 2. Span marbhttp-header vs httparse
        match (&span_res, &hp) {
            (Ok(s_snap), ParseVerdict::Complete(h_snap)) if s_snap == h_snap => {}
            (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {}
            _ => record_diff(&mut report.request_oracle_diff, &mut ok_iter, &mut shown, || {
                format!("REQ-SPAN-DIFF span={span_res:?} hp={hp:?} buf={:?}", String::from_utf8_lossy(&buf))
            }),
        }
        // 3. Span marbhttp-header vs ntex-httparse
        if let (Ok(s_snap), ParseVerdict::Complete(n_snap)) = (&span_res, &ntex) {
            if let Err(err) = request_matches_ntex(s_snap, n_snap) {
                record_diff(&mut report.request_oracle_diff, &mut ok_iter, &mut shown, || {
                    format!("REQ-NTEX-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf))
                });
            }
        }
        // 4. Consumed bounds, idempotence, and lazy parity
        if let Ok(s_snap) = &span_res {
            if s_snap.consumed > buf.len()
                || parse_span_marb_request(&buf[..s_snap.consumed]).as_ref() != Ok(s_snap)
            {
                report.bad_consumed += 1;
                ok_iter = false;
            }
            if let Err(err) = verify_lazy_against_span(&buf, s_snap) {
                record_diff(&mut report.lazy_diff, &mut ok_iter, &mut shown, || {
                    format!("REQ-LAZY-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf))
                });
            }
        } else if let Ok((_, lazy_n)) = lazy::parse_head(&buf) {
            if lazy_n > buf.len() {
                report.bad_consumed += 1;
                ok_iter = false;
            }
        }
        // 5. Secure monotonicity
        if let Ok(span::SecureStatus::Complete(o)) = sec {
            if !matches!(&span_res, Ok(s) if s.consumed == o.consumed && s.headers.len() == o.header_count) {
                report.secure_complete_but_normal_not += 1;
                ok_iter = false;
            }
        }
        // 6. Resumable trickle-split parity
        if iter % resume_stride == 0 {
            if let Err(err) = verify_request_resume_parity(&buf, iter) {
                record_diff(&mut report.resume_diff, &mut ok_iter, &mut shown, || {
                    format!("REQ-RESUME-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf))
                });
            }
        }
        if ok_iter {
            report.request_agree += 1;
        }
    }
}

fn run_response_suite(
    rng: &mut Rng,
    iterations: usize,
    resume_stride: usize,
    report: &mut DiffFuzzReport,
) {
    let seeds: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\n\r\n",
        b"HTTP/1.0 404 Not Found\r\nServer: mh\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 200 \r\nTransfer-Encoding: chunked\r\nX-Trace: 123\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 10\r\n\r\n",
    ];
    let mut shown = 0usize;

    for iter in 0..iterations {
        let mut buf = seeds[rng.below(seeds.len())].to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate_http_head(rng, &buf, true);
        }
        report.response_total += 1;

        let strict = parse_strict_marb_response(&buf);
        let hp = parse_httparse_response(&buf);
        let span_res = parse_span_marb_response(&buf);
        let ntex = parse_ntex_response(&buf);
        let mut sec_out = span::Response::default();
        let sec = span::parse_response_secure_default(&buf, &mut sec_out);
        let mut ok_iter = true;

        // 1. Strict marbhttp-header vs httparse
        if strict != hp {
            record_diff(&mut report.response_oracle_diff, &mut ok_iter, &mut shown, || {
                format!("RESP-STRICT-DIFF strict={strict:?} hp={hp:?} buf={:?}", String::from_utf8_lossy(&buf))
            });
        }
        // 2. Span marbhttp-header vs httparse
        match (&span_res, &hp) {
            (Ok(s_snap), ParseVerdict::Complete(h_snap)) => {
                if let Err(err) = response_span_matches_httparse(s_snap, h_snap) {
                    record_diff(&mut report.response_oracle_diff, &mut ok_iter, &mut shown, || {
                        format!("RESP-SPAN-FIELD-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf))
                    });
                }
            }
            (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {}
            _ => record_diff(&mut report.response_oracle_diff, &mut ok_iter, &mut shown, || {
                format!("RESP-SPAN-VERDICT-DIFF span={span_res:?} hp={hp:?} buf={:?}", String::from_utf8_lossy(&buf))
            }),
        }
        // 3. Span marbhttp-header vs ntex-httparse
        if let (Ok(s_snap), ParseVerdict::Complete(n_snap)) = (&span_res, &ntex) {
            if let Err(err) = response_matches_ntex(s_snap, n_snap) {
                record_diff(&mut report.response_oracle_diff, &mut ok_iter, &mut shown, || {
                    format!("RESP-NTEX-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf))
                });
            }
        }
        // 4. Consumed bounds & idempotence
        if let Ok(s_snap) = &span_res {
            if s_snap.consumed > buf.len()
                || parse_span_marb_response(&buf[..s_snap.consumed]).as_ref() != Ok(s_snap)
            {
                report.bad_consumed += 1;
                ok_iter = false;
            }
        }
        // 5. Secure response monotonicity
        if let Ok(span::SecureResponseStatus::Complete(o)) = sec {
            if !matches!(&span_res, Ok(s) if s.consumed == o.consumed && s.code == o.code && s.headers.len() == o.header_count) {
                report.secure_complete_but_normal_not += 1;
                ok_iter = false;
            }
        }
        // 6. Resumable response & headers parity
        if iter % resume_stride == 0 {
            if let Err(err) = verify_response_resume_parity(&buf, iter) {
                record_diff(&mut report.resume_diff, &mut ok_iter, &mut shown, || {
                    format!("RESP-RESUME-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf))
                });
            }
        }
        if ok_iter {
            report.response_agree += 1;
        }
    }
}

fn run_chunked_suite(rng: &mut Rng, iterations: usize, report: &mut DiffFuzzReport) {
    let seeds: &[&[u8]] = &[
        b"0\r\n\r\n",
        b"5\r\nhello\r\n0\r\n\r\n",
        b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        b"a\r\n0123456789\r\n0\r\nX-Checksum: abc123\r\nX-Sig: def456\r\n\r\n",
        b"3\r\nabc\r\n0\r\nContent-Length: 3\r\n\r\n",
        b"2\r\nhi\r\n0\r\nX_Under: val\r\n\r\n",
    ];
    let mut shown = 0usize;

    for _ in 0..iterations {
        let mut buf = seeds[rng.below(seeds.len())].to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate_chunked(rng, &buf);
        }
        report.chunked_total += 1;
        let mut ok = true;
        match verify_chunked_parity(&buf) {
            Ok(()) => report.chunked_agree += 1,
            Err(err) => record_diff(&mut report.chunked_diff, &mut ok, &mut shown, || {
                format!("CHUNKED-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf))
            }),
        }
    }
}

fn run_difffuzz(
    req_iters: usize,
    resp_iters: usize,
    chunked_iters: usize,
    resume_stride: usize,
) -> DiffFuzzReport {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut report = DiffFuzzReport::default();
    run_request_suite(&mut rng, req_iters, resume_stride, &mut report);
    run_response_suite(&mut rng, resp_iters, resume_stride, &mut report);
    run_chunked_suite(&mut rng, chunked_iters, &mut report);
    report
}

fn main() -> ExitCode {
    let report = run_difffuzz(10_000, 5_000, 5_000, 5);
    println!(
        "req={}/{} resp={}/{} chunked={}/{} req_diff={} resp_diff={} lazy_diff={} resume_diff={} chunked_diff={} secure_mono={} bad_consumed={}",
        report.request_agree,
        report.request_total,
        report.response_agree,
        report.response_total,
        report.chunked_agree,
        report.chunked_total,
        report.request_oracle_diff,
        report.response_oracle_diff,
        report.lazy_diff,
        report.resume_diff,
        report.chunked_diff,
        report.secure_complete_but_normal_not,
        report.bad_consumed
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
