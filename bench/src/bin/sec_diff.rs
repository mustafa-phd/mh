// Differential + truncation evidence for marbhttp-header security hardening.
// Strict marbhttp-header vs upstream httparse (crates.io 1.10.1) must agree on
// Complete/Partial/Error-kind for every input tried. Fast/lazy/secure
// must never panic and must never return a pos beyond the input.
fn strict_marb(buf: &[u8]) -> String {
    let mut hdrs=[marbhttp_header::EMPTY_HEADER; 32]; let mut req=marbhttp_header::Request::new(&mut hdrs);
    match req.parse(buf) { Ok(marbhttp_header::Status::Complete(n)) => format!("Complete({}) count={} method={:?} path={:?}", n, req.headers.len(), req.method, req.path), Ok(marbhttp_header::Status::Partial) => "Partial".to_string(), Err(e) => format!("Err({:?})", e) }
}
fn strict_up(buf: &[u8]) -> String {
    let mut hdrs=[httparse::EMPTY_HEADER; 32]; let mut req=httparse::Request::new(&mut hdrs);
    match req.parse(buf) { Ok(httparse::Status::Complete(n)) => format!("Complete({}) count={} method={:?} path={:?}", n, req.headers.len(), req.method, req.path), Ok(httparse::Status::Partial) => "Partial".to_string(), Err(e) => format!("Err({:?})", e) }
}
use std::process::ExitCode;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SecDiffReport {
    truncation_total: usize,
    mism: usize,
    secure_oob: usize,
    hand_cases_total: usize,
    cm: usize,
    fast_strict_mismatches: usize,
}

impl SecDiffReport {
    fn has_failures(&self) -> bool {
        self.mism > 0 || self.cm > 0 || self.fast_strict_mismatches > 0 || self.secure_oob > 0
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
    // 1. truncations of hparse input, strict differential
    for len in 0..=hparse.len() {
        let buf = &hparse[..len];
        report.truncation_total += 1;
        let a = strict_marb(buf);
        let b = strict_up(buf);
        if a != b {
            report.mism += 1;
            if report.mism <= 5 {
                println!("STRICT-DIFF trunc={} marb={} up={}", len, a, b);
            }
        }
        // fast/lazy/secure never panic, pos<=len
        let mut out = marbhttp_header::span::Request::default();
        if let Ok(n) = marbhttp_header::span::parse_request(buf, &mut out) {
            assert!(
                n <= len && out.count <= 64,
                "fast pos/count out of range trunc={}",
                len
            );
        }
        if let Ok((_, n)) = marbhttp_header::lazy::parse_head(buf) {
            assert!(n <= len, "lazy pos out of range");
        }
        let mut fout = marbhttp_header::span::Request::default();
        if let Ok(marbhttp_header::span::SecureStatus::Complete(outcome)) =
            marbhttp_header::span::parse_request_secure(
                buf,
                &mut fout,
                &marbhttp_header::span::SecureConfig::default(),
            )
        {
            if outcome.consumed > len || outcome.header_count > 64 || fout.count > 64 {
                report.secure_oob += 1;
                if report.secure_oob <= 5 {
                    println!(
                        "SECURE-OOB trunc={} consumed={} header_count={} fout_count={}",
                        len, outcome.consumed, outcome.header_count, fout.count
                    );
                }
            }
        }
    }
    println!(
        "strict-truncations total={} mismatches={}",
        report.truncation_total, report.mism
    );
    // 2. hand cases, strict differential
    let cases: Vec<&[u8]> = vec![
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
    report.hand_cases_total = cases.len();
    for (i, buf) in cases.iter().enumerate() {
        let a = strict_marb(buf);
        let b = strict_up(buf);
        if a != b {
            report.cm += 1;
            println!("CASE-DIFF {} marb={} up={}", i, a, b);
        } else {
            println!("CASE-OK {} {}", i, a);
        }
    }
    println!("hand-cases mismatches={}/{}", report.cm, report.hand_cases_total);
    // 3. fast vs strict agreement on valid normal inputs
    for buf in [
        hparse,
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".as_slice(),
        b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n",
    ] {
        let mut out = marbhttp_header::span::Request::default();
        let fr = marbhttp_header::span::parse_request(buf, &mut out);
        let mut hdrs = [marbhttp_header::EMPTY_HEADER; 32];
        let mut req = marbhttp_header::Request::new(&mut hdrs);
        let strict_res = req.parse(buf);
        let sm = strict_marb(buf);
        println!(
            "FAST-VS-STRICT fast={:?} strict={}",
            fr.map(|n| (n, out.count)),
            sm
        );
        let matches_strict = matches!(
            (fr, strict_res),
            (Ok(fast_n), Ok(marbhttp_header::Status::Complete(strict_n)))
                if fast_n == strict_n && out.count == req.headers.len()
        );
        if !matches_strict {
            report.fast_strict_mismatches += 1;
        }
    }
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
        assert_eq!(report.hand_cases_total, 16);
        assert!(!report.has_failures(), "unexpected sec_diff failures: {report:?}");
        assert_eq!(report.exit_code(), ExitCode::SUCCESS);
    }

    #[test]
    fn sec_diff_report_flags_nonzero_failure_counters() {
        let clean = SecDiffReport {
            truncation_total: 431,
            hand_cases_total: 16,
            ..SecDiffReport::default()
        };
        assert!(!clean.has_failures());
        assert_eq!(clean.exit_code(), ExitCode::SUCCESS);

        for failing in [
            SecDiffReport { mism: 1, ..clean },
            SecDiffReport { cm: 1, ..clean },
            SecDiffReport {
                fast_strict_mismatches: 1,
                ..clean
            },
            SecDiffReport {
                secure_oob: 1,
                ..clean
            },
        ] {
            assert!(failing.has_failures(), "expected failure for {failing:?}");
            assert_eq!(failing.exit_code(), ExitCode::FAILURE);
        }
    }
}
