// Differential + truncation evidence for marbhttp-header & marbhttp-body
// security hardening.
// Strict marbhttp-header vs upstream httparse (1.10.1) must agree on
// Complete (exact consumed bytes, version, method/path or code/reason, header
// count, and exact header name/value slices), Partial, and Error-kind for
// every request and response input tried; ntex-httparse must agree on all
// fields whenever both complete; lazy, resumable, and chunked body decoders
// must maintain strict cross-mode and oracle parity.

use std::process::ExitCode;

use bench::diff_oracle::{
    parse_httparse_request, parse_httparse_response, parse_ntex_request, parse_ntex_response,
    parse_span_marb_request, parse_span_marb_response, parse_strict_marb_request,
    parse_strict_marb_response, request_matches_ntex, response_matches_ntex,
    verify_chunked_parity, verify_lazy_against_span, verify_request_resume_parity,
    verify_response_resume_parity, ParseVerdict,
};
use marbhttp_header::{lazy, span};

const RESP_SAMPLE: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\n",
    "Date: Tue, 22 Dec 2026 16:00:00 GMT\r\n",
    "Server: marbhttp/0.1\r\n",
    "Content-Type: application/json; charset=utf-8\r\n",
    "Content-Length: 128\r\n",
    "Connection: keep-alive\r\n",
    "Cache-Control: no-store\r\n",
    "X-Request-Id: req-0192837465\r\n",
    "\r\n",
)
.as_bytes();

const CHUNKED_SAMPLE: &[u8] =
    b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: sha256=abc\r\n\r\n";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SecDiffReport {
    truncation_total: usize,
    response_truncation_total: usize,
    chunked_truncation_total: usize,
    mism: usize,
    response_mism: usize,
    ntex_mism: usize,
    secure_oob: usize,
    hand_cases_total: usize,
    response_hand_cases_total: usize,
    cm: usize,
    response_cm: usize,
    fast_strict_mismatches: usize,
    lazy_mismatches: usize,
    resume_mismatches: usize,
    chunked_mismatches: usize,
}

impl SecDiffReport {
    fn has_failures(&self) -> bool {
        self.mism > 0
            || self.response_mism > 0
            || self.ntex_mism > 0
            || self.cm > 0
            || self.response_cm > 0
            || self.fast_strict_mismatches > 0
            || self.secure_oob > 0
            || self.lazy_mismatches > 0
            || self.resume_mismatches > 0
            || self.chunked_mismatches > 0
    }

    fn exit_code(&self) -> ExitCode {
        if self.has_failures() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }
}

fn run_sec_diff() -> SecDiffReport {
    let hparse: &[u8] = bench::REQ_B430;
    let mut report = SecDiffReport::default();

    // 1. Byte-by-byte truncations of request input
    for len in 0..=hparse.len() {
        let buf = &hparse[..len];
        report.truncation_total += 1;
        let a = parse_strict_marb_request(buf);
        let b = parse_httparse_request(buf);
        if a != b {
            report.mism += 1;
            if report.mism <= 5 {
                println!("REQ-STRICT-DIFF trunc={len} marb={a:?} up={b:?}");
            }
        }
        if let (ParseVerdict::Complete(ms), ParseVerdict::Complete(ns)) =
            (&a, parse_ntex_request(buf))
        {
            if let Err(err) = request_matches_ntex(ms, &ns) {
                report.ntex_mism += 1;
                if report.ntex_mism <= 5 {
                    println!("REQ-NTEX-DIFF trunc={len} {err}");
                }
            }
        }
        // fast/lazy/secure never panic, pos <= len
        let mut out = span::Request::default();
        if let Ok(n) = span::parse_request(buf, &mut out) {
            assert!(
                n <= len && out.count <= 64,
                "fast pos/count out of range trunc={len}"
            );
        }
        if let Ok((_, n)) = lazy::parse_head(buf) {
            assert!(n <= len, "lazy pos out of range");
        }
        let mut fout = span::Request::default();
        if let Ok(span::SecureStatus::Complete(outcome)) =
            span::parse_request_secure(buf, &mut fout, &span::SecureConfig::default())
        {
            if outcome.consumed > len || outcome.header_count > 64 || fout.count > 64 {
                report.secure_oob += 1;
                if report.secure_oob <= 5 {
                    println!(
                        "SECURE-REQ-OOB trunc={len} consumed={} header_count={} fout_count={}",
                        outcome.consumed, outcome.header_count, fout.count
                    );
                }
            }
        }
    }
    println!(
        "strict-req-truncations total={} mismatches={}",
        report.truncation_total, report.mism
    );

    // 2. Byte-by-byte truncations of response input
    for len in 0..=RESP_SAMPLE.len() {
        let buf = &RESP_SAMPLE[..len];
        report.response_truncation_total += 1;
        let a = parse_strict_marb_response(buf);
        let b = parse_httparse_response(buf);
        if a != b {
            report.response_mism += 1;
            if report.response_mism <= 5 {
                println!("RESP-STRICT-DIFF trunc={len} marb={a:?} up={b:?}");
            }
        }
        if let (ParseVerdict::Complete(ms), ParseVerdict::Complete(ns)) =
            (&a, parse_ntex_response(buf))
        {
            if let Err(err) = response_matches_ntex(ms, &ns) {
                report.ntex_mism += 1;
                if report.ntex_mism <= 5 {
                    println!("RESP-NTEX-DIFF trunc={len} {err}");
                }
            }
        }
        let mut rout = span::Response::default();
        if let Ok(n) = span::parse_response(buf, &mut rout) {
            assert!(
                n <= len && rout.count <= 64,
                "fast resp pos/count out of range trunc={len}"
            );
        }
        let mut srout = span::Response::default();
        if let Ok(span::SecureResponseStatus::Complete(outcome)) =
            span::parse_response_secure(buf, &mut srout, &span::SecureConfig::default())
        {
            if outcome.consumed > len || outcome.header_count > 64 || srout.count > 64 {
                report.secure_oob += 1;
                if report.secure_oob <= 5 {
                    println!(
                        "SECURE-RESP-OOB trunc={len} consumed={} header_count={} srout_count={}",
                        outcome.consumed, outcome.header_count, srout.count
                    );
                }
            }
        }
    }
    println!(
        "strict-resp-truncations total={} mismatches={}",
        report.response_truncation_total, report.response_mism
    );

    // 3. Hand-crafted adversarial request cases
    let req_cases: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\t: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding\x0b: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n Content-Length: 5\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n\tContent-Length: 5\r\n\r\n",
        b"GET / HTTP/1.1\r\nHo\x00st: a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
        b"GET / HTTP/1.1\rX: y\r\n\r\n",
        b"GET / HTTP/1.1\nHost: a\n\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\nEXTRA",
        b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
        b"FOO / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: \xff\xfe\r\n\r\n",
    ];
    report.hand_cases_total = req_cases.len();
    for (i, &buf) in req_cases.iter().enumerate() {
        let a = parse_strict_marb_request(buf);
        let b = parse_httparse_request(buf);
        if a != b {
            report.cm += 1;
            println!("REQ-CASE-DIFF {i} marb={a:?} up={b:?}");
        }
        if let (ParseVerdict::Complete(ms), ParseVerdict::Complete(ns)) =
            (&a, parse_ntex_request(buf))
        {
            if let Err(err) = request_matches_ntex(ms, &ns) {
                report.ntex_mism += 1;
                println!("REQ-CASE-NTEX-DIFF {i} {err}");
            }
        }
        if let Err(err) = verify_request_resume_parity(buf, i) {
            report.resume_mismatches += 1;
            println!("REQ-CASE-RESUME-DIFF {i} {err}");
        }
    }
    println!(
        "req-hand-cases mismatches={}/{}",
        report.cm, report.hand_cases_total
    );

    // 4. Hand-crafted adversarial response cases
    let resp_cases: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nServer: a\r\n\r\n",
        b"HTTP/1.1 200 \r\nX: 1\r\n\r\n",
        b"HTTP/1.1 200\r\nX: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Name: v\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n",
        b"HTTP/1.1 200 OK\nX: 1\n\n",
        b"HTTP/1.1 200 OK\r\nX: \xff\xfe\r\n\r\n",
        b"HTTP/1.1 999 Custom\r\nX: 1\r\n\r\nEXTRA",
        b"HTTP/1.1 20a OK\r\nX: 1\r\n\r\n",
    ];
    report.response_hand_cases_total = resp_cases.len();
    for (i, &buf) in resp_cases.iter().enumerate() {
        let a = parse_strict_marb_response(buf);
        let b = parse_httparse_response(buf);
        if a != b {
            report.response_cm += 1;
            println!("RESP-CASE-DIFF {i} marb={a:?} up={b:?}");
        }
        if let (ParseVerdict::Complete(ms), ParseVerdict::Complete(ns)) =
            (&a, parse_ntex_response(buf))
        {
            if let Err(err) = response_matches_ntex(ms, &ns) {
                report.ntex_mism += 1;
                println!("RESP-CASE-NTEX-DIFF {i} {err}");
            }
        }
        if let Err(err) = verify_response_resume_parity(buf, i) {
            report.resume_mismatches += 1;
            println!("RESP-CASE-RESUME-DIFF {i} {err}");
        }
    }
    println!(
        "resp-hand-cases mismatches={}/{}",
        report.response_cm, report.response_hand_cases_total
    );

    // 5. Fast span vs strict vs lazy vs resumable on valid requests & responses
    for (i, buf) in [
        hparse,
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(),
        b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n",
    ]
    .iter()
    .enumerate()
    {
        let span_res = parse_span_marb_request(buf);
        let strict_res = parse_strict_marb_request(buf);
        match (span_res, strict_res) {
            (Ok(s_snap), ParseVerdict::Complete(st_snap)) if s_snap == st_snap => {
                if let Err(err) = verify_lazy_against_span(buf, &s_snap) {
                    report.lazy_mismatches += 1;
                    println!("FAST-VS-LAZY-DIFF {i} {err}");
                }
            }
            (a, b) => {
                report.fast_strict_mismatches += 1;
                println!("FAST-VS-STRICT-REQ-DIFF {i} fast={a:?} strict={b:?}");
            }
        }
        if let Err(err) = verify_request_resume_parity(buf, i) {
            report.resume_mismatches += 1;
            println!("FAST-REQ-RESUME-DIFF {i} {err}");
        }
    }

    for (i, buf) in [
        RESP_SAMPLE,
        b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    ]
    .iter()
    .enumerate()
    {
        let span_res = parse_span_marb_response(buf);
        let strict_res = parse_strict_marb_response(buf);
        if !matches!((span_res, strict_res), (Ok(s_snap), ParseVerdict::Complete(st_snap)) if s_snap == st_snap)
        {
            report.fast_strict_mismatches += 1;
            println!("FAST-VS-STRICT-RESP-DIFF {i}");
        }
        if let Err(err) = verify_response_resume_parity(buf, i) {
            report.resume_mismatches += 1;
            println!("FAST-RESP-RESUME-DIFF {i} {err}");
        }
    }

    // 6. Chunked body truncations and adversarial cases
    for len in 0..=CHUNKED_SAMPLE.len() {
        report.chunked_truncation_total += 1;
        if let Err(err) = verify_chunked_parity(&CHUNKED_SAMPLE[..len]) {
            report.chunked_mismatches += 1;
            if report.chunked_mismatches <= 5 {
                println!("CHUNKED-TRUNC-DIFF len={len} {err}");
            }
        }
    }
    let chunked_adversarial: &[&[u8]] = &[
        b"0\r\n\r\n",
        b"0\r\nContent-Length: 5\r\n\r\n",
        b"0\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"0\r\nHost: evil.com\r\n\r\n",
        b"0\r\nX_Under: 1\r\n\r\n",
        b"5\nhello\n0\n\n",
        b"ffffffffffffffff\r\n",
        b"10000000000000000\r\n",
        b"5;ext=1\r\nhello\r\n0\r\n\r\nPIPELINED",
    ];
    for (i, &case) in chunked_adversarial.iter().enumerate() {
        if let Err(err) = verify_chunked_parity(case) {
            report.chunked_mismatches += 1;
            println!("CHUNKED-CASE-DIFF {i} {err}");
        }
    }
    println!(
        "chunked-truncations={} chunked_mismatches={} ntex_mism={} lazy_mism={} resume_mism={}",
        report.chunked_truncation_total,
        report.chunked_mismatches,
        report.ntex_mism,
        report.lazy_mismatches,
        report.resume_mismatches
    );

    report
}

fn main() -> ExitCode {
    run_sec_diff().exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec_diff_suite_has_zero_failures() {
        let report = run_sec_diff();
        assert_eq!(report.truncation_total, bench::REQ_B430.len() + 1);
        assert_eq!(report.response_truncation_total, RESP_SAMPLE.len() + 1);
        assert_eq!(report.chunked_truncation_total, CHUNKED_SAMPLE.len() + 1);
        assert_eq!(report.hand_cases_total, 16);
        assert_eq!(report.response_hand_cases_total, 12);
        assert!(
            !report.has_failures(),
            "unexpected sec_diff failures: {report:?}"
        );
        assert_eq!(report.exit_code(), ExitCode::SUCCESS);
    }

    #[test]
    fn sec_diff_report_flags_nonzero_failure_counters() {
        let clean = SecDiffReport {
            truncation_total: 431,
            response_truncation_total: 200,
            chunked_truncation_total: 50,
            hand_cases_total: 16,
            response_hand_cases_total: 12,
            ..SecDiffReport::default()
        };
        assert!(!clean.has_failures());
        assert_eq!(clean.exit_code(), ExitCode::SUCCESS);

        for failing in [
            SecDiffReport { mism: 1, ..clean },
            SecDiffReport {
                response_mism: 1,
                ..clean
            },
            SecDiffReport {
                ntex_mism: 1,
                ..clean
            },
            SecDiffReport { cm: 1, ..clean },
            SecDiffReport {
                response_cm: 1,
                ..clean
            },
            SecDiffReport {
                fast_strict_mismatches: 1,
                ..clean
            },
            SecDiffReport {
                secure_oob: 1,
                ..clean
            },
            SecDiffReport {
                lazy_mismatches: 1,
                ..clean
            },
            SecDiffReport {
                resume_mismatches: 1,
                ..clean
            },
            SecDiffReport {
                chunked_mismatches: 1,
                ..clean
            },
        ] {
            assert!(failing.has_failures(), "expected failure for {failing:?}");
            assert_eq!(failing.exit_code(), ExitCode::FAILURE);
        }
    }
}
