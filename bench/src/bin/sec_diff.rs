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
    check_strict_and_ntex, record_capped, verify_chunked_parity, HttpMessageOracle, ParseVerdict,
    RequestOracle, ResponseOracle,
};
use bench::DiffReport;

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

impl DiffReport for SecDiffReport {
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
}

fn sweep_truncations<M: HttpMessageOracle>(sample: &[u8], report: &mut SecDiffReport) -> (usize, usize) {
    let (mut total, mut mism) = (0usize, 0usize);
    for len in 0..=sample.len() {
        let buf = &sample[..len];
        total += 1;
        check_strict_and_ntex::<M>(buf, &format!("TRUNC trunc={len}"), 5, &mut mism, &mut report.ntex_mism);
        if let Some((n, count)) = M::parse_span_counts(buf) {
            assert!(n <= len && count <= 64, "fast pos/count out of range trunc={len}");
        }
        if let Some(n) = M::lazy_consumed(buf) {
            assert!(n <= len, "lazy pos out of range");
        }
        if let Some((consumed, header_count, out_count)) = M::parse_secure_counts(buf) {
            if consumed > len || header_count > 64 || out_count > 64 {
                record_capped(&mut report.secure_oob, 5, || {
                    format!("SECURE-{}-OOB trunc={len} consumed={consumed} header_count={header_count} count={out_count}", M::TAG)
                });
            }
        }
    }
    (total, mism)
}

fn sweep_hand_cases<M: HttpMessageOracle>(cases: &[&[u8]], report: &mut SecDiffReport) -> (usize, usize) {
    let mut cm = 0usize;
    for (i, &buf) in cases.iter().enumerate() {
        check_strict_and_ntex::<M>(buf, &format!("CASE {i}"), usize::MAX, &mut cm, &mut report.ntex_mism);
        if let Err(err) = M::verify_resume(buf, i) {
            record_capped(&mut report.resume_mismatches, usize::MAX, || format!("{}-CASE-RESUME-DIFF {i} {err}", M::TAG));
        }
    }
    (cases.len(), cm)
}

fn sweep_valid_cases<M: HttpMessageOracle>(cases: &[&[u8]], report: &mut SecDiffReport) {
    for (i, &buf) in cases.iter().enumerate() {
        match (M::parse_span(buf), M::parse_strict(buf)) {
            (Ok(s_snap), ParseVerdict::Complete(st_snap)) if s_snap == st_snap => {
                if let Err(err) = M::verify_lazy(buf, &s_snap) {
                    record_capped(&mut report.lazy_mismatches, usize::MAX, || format!("FAST-VS-LAZY-DIFF {i} {err}"));
                }
            }
            (a, b) => record_capped(&mut report.fast_strict_mismatches, usize::MAX, || {
                format!("FAST-VS-STRICT-{}-DIFF {i} fast={a:?} strict={b:?}", M::TAG)
            }),
        }
        if let Err(err) = M::verify_resume(buf, i) {
            record_capped(&mut report.resume_mismatches, usize::MAX, || format!("FAST-{}-RESUME-DIFF {i} {err}", M::TAG));
        }
    }
}

fn run_sec_diff() -> SecDiffReport {
    let hparse: &[u8] = bench::REQ_B430;
    let mut report = SecDiffReport::default();

    // 1 & 2. Byte-by-byte truncations of request & response inputs
    (report.truncation_total, report.mism) = sweep_truncations::<RequestOracle>(hparse, &mut report);
    println!("strict-req-truncations total={} mismatches={}", report.truncation_total, report.mism);
    (report.response_truncation_total, report.response_mism) = sweep_truncations::<ResponseOracle>(RESP_SAMPLE, &mut report);
    println!("strict-resp-truncations total={} mismatches={}", report.response_truncation_total, report.response_mism);

    // 3 & 4. Hand-crafted adversarial request & response cases
    const REQ_CASES: &[&[u8]] = &[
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
    (report.hand_cases_total, report.cm) = sweep_hand_cases::<RequestOracle>(REQ_CASES, &mut report);
    println!("req-hand-cases mismatches={}/{}", report.cm, report.hand_cases_total);

    const RESP_CASES: &[&[u8]] = &[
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
    (report.response_hand_cases_total, report.response_cm) = sweep_hand_cases::<ResponseOracle>(RESP_CASES, &mut report);
    println!("resp-hand-cases mismatches={}/{}", report.response_cm, report.response_hand_cases_total);

    // 5. Fast span vs strict vs lazy vs resumable on valid requests & responses
    sweep_valid_cases::<RequestOracle>(
        &[hparse, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n"],
        &mut report,
    );
    sweep_valid_cases::<ResponseOracle>(
        &[RESP_SAMPLE, b"HTTP/1.1 204 No Content\r\n\r\n", b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"],
        &mut report,
    );

    // 6. Chunked body truncations and adversarial cases
    for len in 0..=CHUNKED_SAMPLE.len() {
        report.chunked_truncation_total += 1;
        if let Err(err) = verify_chunked_parity(&CHUNKED_SAMPLE[..len]) {
            record_capped(&mut report.chunked_mismatches, 5, || format!("CHUNKED-TRUNC-DIFF len={len} {err}"));
        }
    }
    const CHUNKED_ADVERSARIAL: &[&[u8]] = &[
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
    for (i, &case) in CHUNKED_ADVERSARIAL.iter().enumerate() {
        if let Err(err) = verify_chunked_parity(case) {
            record_capped(&mut report.chunked_mismatches, usize::MAX, || format!("CHUNKED-CASE-DIFF {i} {err}"));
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
            SecDiffReport { response_mism: 1, ..clean },
            SecDiffReport { ntex_mism: 1, ..clean },
            SecDiffReport { cm: 1, ..clean },
            SecDiffReport { response_cm: 1, ..clean },
            SecDiffReport { fast_strict_mismatches: 1, ..clean },
            SecDiffReport { secure_oob: 1, ..clean },
            SecDiffReport { lazy_mismatches: 1, ..clean },
            SecDiffReport { resume_mismatches: 1, ..clean },
            SecDiffReport { chunked_mismatches: 1, ..clean },
        ] {
            assert!(failing.has_failures(), "expected failure for {failing:?}");
            assert_eq!(failing.exit_code(), ExitCode::FAILURE);
        }
    }
}
