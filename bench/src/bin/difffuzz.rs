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

fn mutate_http_head(rng: &mut Rng, base: &[u8], is_response: bool) -> Vec<u8> {
    let mut v = base.to_vec();
    match rng.below(7) {
        0 => {
            if !v.is_empty() {
                let i = rng.below(v.len());
                v.remove(i);
            }
        }
        1 => {
            if !v.is_empty() {
                let i = rng.below(v.len());
                v[i] = rng.byte();
            }
        }
        2 => {
            let m: &[u8] = match rng.below(8) {
                0 => b"\r\n",
                1 => b"\r",
                2 => b"\n",
                3 => b"\x00",
                4 => b":",
                5 => b" ",
                6 => b"\t",
                _ => b";",
            };
            let i = rng.below(v.len() + 1);
            for (j, b) in m.iter().enumerate() {
                v.insert(i + j, *b);
            }
        }
        3 => {
            let i = rng.below(v.len() + 1);
            v.insert(i, rng.byte());
        }
        4 => {
            // delete a header line
            let mut lines: Vec<&[u8]> = v.split(|b| *b == b'\n').collect();
            if lines.len() > 3 {
                let i = 1 + rng.below(lines.len() - 2);
                lines.remove(i);
                v = lines.join(&b'\n');
            }
        }
        5 => {
            // duplicate a header line
            let lines: Vec<&[u8]> = v.split(|b| *b == b'\n').collect();
            if lines.len() > 3 {
                let i = 1 + rng.below(lines.len() - 2);
                let mut out = Vec::new();
                for (j, l) in lines.iter().enumerate() {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                    if j == i {
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                }
                v = out;
            }
        }
        _ => {
            if is_response {
                // replace status code
                let codes: &[&[u8]] = &[b"100", b"200", b"204", b"304", b"400", b"404", b"503"];
                if v.len() >= 12 && v.starts_with(b"HTTP/1.") {
                    let c = codes[rng.below(codes.len())];
                    v[9..12].copy_from_slice(c);
                }
            } else {
                // replace method
                let ms: &[&[u8]] = &[b"GET", b"POST", b"FOO", b"DELETE", b"HEAD", b"XYZ"];
                if let Some(sp) = v.iter().position(|b| *b == b' ') {
                    let mut out = ms[rng.below(ms.len())].to_vec();
                    out.extend_from_slice(&v[sp..]);
                    v = out;
                }
            }
        }
    }
    v
}

fn mutate_chunked(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    match rng.below(6) {
        0 => {
            if !v.is_empty() {
                let i = rng.below(v.len());
                v.remove(i);
            }
        }
        1 => {
            if !v.is_empty() {
                let i = rng.below(v.len());
                v[i] = rng.byte();
            }
        }
        2 => {
            let m: &[u8] = match rng.below(8) {
                0 => b"\r\n",
                1 => b"\r",
                2 => b"\n",
                3 => b";ext=1",
                4 => b"0\r\n\r\n",
                5 => b" ",
                6 => b"\t",
                _ => b"X-Tr: v\r\n",
            };
            let i = rng.below(v.len() + 1);
            for (j, b) in m.iter().enumerate() {
                v.insert(i + j, *b);
            }
        }
        3 => {
            // truncate
            if !v.is_empty() {
                let new_len = rng.below(v.len());
                v.truncate(new_len);
            }
        }
        4 => {
            // append pipelined bytes
            v.extend_from_slice(b"GET /next HTTP/1.1\r\n");
        }
        _ => {
            let i = rng.below(v.len() + 1);
            v.insert(i, rng.byte());
        }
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

impl DiffFuzzReport {
    fn has_failures(&self) -> bool {
        self.request_oracle_diff > 0
            || self.response_oracle_diff > 0
            || self.lazy_diff > 0
            || self.resume_diff > 0
            || self.chunked_diff > 0
            || self.secure_complete_but_normal_not > 0
            || self.bad_consumed > 0
    }

    fn exit_code(&self) -> ExitCode {
        if self.has_failures() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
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
        let base = seeds[rng.below(seeds.len())];
        let mut buf = base.to_vec();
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

        // 1. Strict marbhttp-header vs httparse (full verdict + all fields)
        if strict != hp {
            report.request_oracle_diff += 1;
            ok_iter = false;
            if shown < 5 {
                shown += 1;
                println!(
                    "REQ-STRICT-DIFF strict={strict:?} hp={hp:?} buf={:?}",
                    String::from_utf8_lossy(&buf)
                );
            }
        }

        // 2. Span marbhttp-header vs httparse (completion + full snapshot equality)
        match (&span_res, &hp) {
            (Ok(s_snap), ParseVerdict::Complete(h_snap)) => {
                if s_snap != h_snap {
                    report.request_oracle_diff += 1;
                    ok_iter = false;
                    if shown < 5 {
                        shown += 1;
                        println!(
                            "REQ-SPAN-FIELD-DIFF span={s_snap:?} hp={h_snap:?} buf={:?}",
                            String::from_utf8_lossy(&buf)
                        );
                    }
                }
            }
            (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {}
            _ => {
                report.request_oracle_diff += 1;
                ok_iter = false;
                if shown < 5 {
                    shown += 1;
                    println!(
                        "REQ-SPAN-VERDICT-DIFF span={span_res:?} hp={hp:?} buf={:?}",
                        String::from_utf8_lossy(&buf)
                    );
                }
            }
        }

        // 3. Span marbhttp-header vs ntex-httparse (field parity whenever both complete)
        if let (Ok(s_snap), ParseVerdict::Complete(n_snap)) = (&span_res, &ntex) {
            if let Err(err) = request_matches_ntex(s_snap, n_snap) {
                report.request_oracle_diff += 1;
                ok_iter = false;
                if shown < 5 {
                    shown += 1;
                    println!("REQ-NTEX-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf));
                }
            }
        }

        // 4. Consumed bounds, idempotence, and lazy parity
        if let Ok(s_snap) = &span_res {
            if s_snap.consumed > buf.len() {
                report.bad_consumed += 1;
                ok_iter = false;
            } else {
                match parse_span_marb_request(&buf[..s_snap.consumed]) {
                    Ok(re_snap) if re_snap == *s_snap => {}
                    _ => {
                        report.bad_consumed += 1;
                        ok_iter = false;
                    }
                }
            }
            if let Err(err) = verify_lazy_against_span(&buf, s_snap) {
                report.lazy_diff += 1;
                ok_iter = false;
                if shown < 5 {
                    shown += 1;
                    println!("REQ-LAZY-DIFF {err} buf={:?}", String::from_utf8_lossy(&buf));
                }
            }
        } else if let Ok((_, lazy_n)) = lazy::parse_head(&buf) {
            if lazy_n > buf.len() {
                report.bad_consumed += 1;
                ok_iter = false;
            }
        }

        // 5. Secure monotonicity
        if let Ok(span::SecureStatus::Complete(outcome)) = sec {
            match &span_res {
                Ok(s_snap)
                    if s_snap.consumed == outcome.consumed
                        && s_snap.headers.len() == outcome.header_count => {}
                _ => {
                    report.secure_complete_but_normal_not += 1;
                    ok_iter = false;
                }
            }
        }

        // 6. Resumable trickle-split parity (request + secure request + headers)
        if iter % resume_stride == 0 {
            if let Err(err) = verify_request_resume_parity(&buf, iter) {
                report.resume_diff += 1;
                ok_iter = false;
                if shown < 5 {
                    shown += 1;
                    println!(
                        "REQ-RESUME-DIFF {err} buf={:?}",
                        String::from_utf8_lossy(&buf)
                    );
                }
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
        let base = seeds[rng.below(seeds.len())];
        let mut buf = base.to_vec();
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
            report.response_oracle_diff += 1;
            ok_iter = false;
            if shown < 5 {
                shown += 1;
                println!(
                    "RESP-STRICT-DIFF strict={strict:?} hp={hp:?} buf={:?}",
                    String::from_utf8_lossy(&buf)
                );
            }
        }

        // 2. Span marbhttp-header vs httparse
        match (&span_res, &hp) {
            (Ok(s_snap), ParseVerdict::Complete(h_snap)) => {
                if let Err(err) = response_span_matches_httparse(s_snap, h_snap) {
                    report.response_oracle_diff += 1;
                    ok_iter = false;
                    if shown < 5 {
                        shown += 1;
                        println!(
                            "RESP-SPAN-FIELD-DIFF {err} buf={:?}",
                            String::from_utf8_lossy(&buf)
                        );
                    }
                }
            }
            (Err(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {}
            _ => {
                report.response_oracle_diff += 1;
                ok_iter = false;
                if shown < 5 {
                    shown += 1;
                    println!(
                        "RESP-SPAN-VERDICT-DIFF span={span_res:?} hp={hp:?} buf={:?}",
                        String::from_utf8_lossy(&buf)
                    );
                }
            }
        }

        // 3. Span marbhttp-header vs ntex-httparse
        if let (Ok(s_snap), ParseVerdict::Complete(n_snap)) = (&span_res, &ntex) {
            if let Err(err) = response_matches_ntex(s_snap, n_snap) {
                report.response_oracle_diff += 1;
                ok_iter = false;
                if shown < 5 {
                    shown += 1;
                    println!(
                        "RESP-NTEX-DIFF {err} buf={:?}",
                        String::from_utf8_lossy(&buf)
                    );
                }
            }
        }

        // 4. Consumed bounds & idempotence
        if let Ok(s_snap) = &span_res {
            if s_snap.consumed > buf.len() {
                report.bad_consumed += 1;
                ok_iter = false;
            } else {
                match parse_span_marb_response(&buf[..s_snap.consumed]) {
                    Ok(re_snap) if re_snap == *s_snap => {}
                    _ => {
                        report.bad_consumed += 1;
                        ok_iter = false;
                    }
                }
            }
        }

        // 5. Secure response monotonicity
        if let Ok(span::SecureResponseStatus::Complete(outcome)) = sec {
            match &span_res {
                Ok(s_snap)
                    if s_snap.consumed == outcome.consumed
                        && s_snap.code == outcome.code
                        && s_snap.headers.len() == outcome.header_count => {}
                _ => {
                    report.secure_complete_but_normal_not += 1;
                    ok_iter = false;
                }
            }
        }

        // 6. Resumable response & headers parity
        if iter % resume_stride == 0 {
            if let Err(err) = verify_response_resume_parity(&buf, iter) {
                report.resume_diff += 1;
                ok_iter = false;
                if shown < 5 {
                    shown += 1;
                    println!(
                        "RESP-RESUME-DIFF {err} buf={:?}",
                        String::from_utf8_lossy(&buf)
                    );
                }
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
        let base = seeds[rng.below(seeds.len())];
        let mut buf = base.to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate_chunked(rng, &buf);
        }
        report.chunked_total += 1;
        match verify_chunked_parity(&buf) {
            Ok(()) => report.chunked_agree += 1,
            Err(err) => {
                report.chunked_diff += 1;
                if shown < 5 {
                    shown += 1;
                    println!(
                        "CHUNKED-DIFF {err} buf={:?}",
                        String::from_utf8_lossy(&buf)
                    );
                }
            }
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
            DiffFuzzReport {
                request_oracle_diff: 1,
                ..clean
            },
            DiffFuzzReport {
                response_oracle_diff: 1,
                ..clean
            },
            DiffFuzzReport {
                lazy_diff: 1,
                ..clean
            },
            DiffFuzzReport {
                resume_diff: 1,
                ..clean
            },
            DiffFuzzReport {
                chunked_diff: 1,
                ..clean
            },
            DiffFuzzReport {
                secure_complete_but_normal_not: 1,
                ..clean
            },
            DiffFuzzReport {
                bad_consumed: 1,
                ..clean
            },
        ] {
            assert!(failing.has_failures(), "expected failure for {failing:?}");
            assert_eq!(failing.exit_code(), ExitCode::FAILURE);
        }
    }
}
