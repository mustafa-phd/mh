use std::process::ExitCode;

use bench::diff_oracle::{
    check_strict_and_ntex, record_capped, verify_chunked_parity, HttpMessageOracle, ParseVerdict,
    RequestOracle, ResponseOracle,
};
use bench::DiffReport;

const RESP_SAMPLE: &[u8] = b"HTTP/1.1 200 OK\r\nDate: Tue, 22 Dec 2026 16:00:00 GMT\r\nServer: marbhttp/0.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 128\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nX-Request-Id: req-0192837465\r\n\r\n";
const CHUNKED_SAMPLE: &[u8] =
    b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: sha256=abc\r\n\r\n";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SecDiffReport {
    totals: [usize; 5], // req_tr, resp_tr, chk_tr, req_hand, resp_hand
    fails: [usize; 10], // mism, resp_mism, ntex, cm, resp_cm, fast_strict, sec_oob, lazy, resume, chk
}
impl DiffReport for SecDiffReport {
    fn has_failures(&self) -> bool {
        self.fails.iter().any(|&c| c > 0)
    }
}

fn sweep_msg<M: HttpMessageOracle>(
    sample: &[u8],
    hand: &[&[u8]],
    valid: &[&[u8]],
    r: &mut SecDiffReport,
) -> (usize, usize, usize, usize) {
    let (mut tm, mut cm) = (0, 0);
    for len in 0..=sample.len() {
        let buf = &sample[..len];
        check_strict_and_ntex::<M>(buf, &format!("TRUNC trunc={len}"), 5, &mut tm, &mut r.fails[2]);
        if let Ok(s) = M::parse_span(buf) {
            assert!(s.consumed <= len && s.headers.len() <= 64);
        }
        if let Some(n) = M::lazy_consumed(buf) {
            assert!(n <= len);
        }
        if let Some((c, hc, oc, _)) = M::parse_secure_info(buf) {
            if c > len || hc > 64 || oc > 64 {
                record_capped(&mut r.fails[6], 5, || {
                    format!("SECURE-{}-OOB trunc={len} c={c} hc={hc} oc={oc}", M::TAG)
                });
            }
        }
    }
    for (i, &buf) in hand.iter().enumerate() {
        check_strict_and_ntex::<M>(buf, &format!("CASE {i}"), usize::MAX, &mut cm, &mut r.fails[2]);
        if let Err(e) = M::verify_resume(buf, i) {
            record_capped(&mut r.fails[8], usize::MAX, || {
                format!("{}-CASE-RESUME-DIFF {i} {e}", M::TAG)
            });
        }
    }
    for (i, &buf) in valid.iter().enumerate() {
        match (M::parse_span(buf), M::parse_strict(buf)) {
            (Ok(s), ParseVerdict::Complete(st)) if s == st => {
                if let Err(e) = M::verify_lazy(buf, &s) {
                    record_capped(&mut r.fails[7], usize::MAX, || {
                        format!("FAST-VS-LAZY-DIFF {i} {e}")
                    });
                }
            }
            (a, b) => record_capped(&mut r.fails[5], usize::MAX, || {
                format!("FAST-VS-STRICT-{}-DIFF {i} fast={a:?} strict={b:?}", M::TAG)
            }),
        }
        if let Err(e) = M::verify_resume(buf, i) {
            record_capped(&mut r.fails[8], usize::MAX, || {
                format!("FAST-{}-RESUME-DIFF {i} {e}", M::TAG)
            });
        }
    }
    (sample.len() + 1, tm, hand.len(), cm)
}

fn run_sec_diff() -> SecDiffReport {
    const REQ_C: &[&[u8]] = &[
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
    const RESP_C: &[&[u8]] = &[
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
    const CHK_C: &[&[u8]] = &[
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
    let (h, mut r) = (bench::REQ_B430, SecDiffReport::default());
    let req_v = [
        h,
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n",
    ];
    let resp_v = [
        RESP_SAMPLE,
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    ];
    (r.totals[0], r.fails[0], r.totals[3], r.fails[3]) =
        sweep_msg::<RequestOracle>(h, REQ_C, &req_v, &mut r);
    println!(
        "strict-req-truncations total={} mismatches={}\nreq-hand-cases mismatches={}/{}",
        r.totals[0], r.fails[0], r.fails[3], r.totals[3]
    );
    (r.totals[1], r.fails[1], r.totals[4], r.fails[4]) =
        sweep_msg::<ResponseOracle>(RESP_SAMPLE, RESP_C, &resp_v, &mut r);
    println!(
        "strict-resp-truncations total={} mismatches={}\nresp-hand-cases mismatches={}/{}",
        r.totals[1], r.fails[1], r.fails[4], r.totals[4]
    );
    r.totals[2] = CHUNKED_SAMPLE.len() + 1;
    for len in 0..=CHUNKED_SAMPLE.len() {
        if let Err(e) = verify_chunked_parity(&CHUNKED_SAMPLE[..len]) {
            record_capped(&mut r.fails[9], 5, || format!("CHUNKED-TRUNC-DIFF len={len} {e}"));
        }
    }
    for (i, &c) in CHK_C.iter().enumerate() {
        if let Err(e) = verify_chunked_parity(c) {
            record_capped(&mut r.fails[9], usize::MAX, || format!("CHUNKED-CASE-DIFF {i} {e}"));
        }
    }
    println!(
        "chunked-truncations={} chunked_mismatches={} ntex_mism={} lazy_mism={} resume_mism={}",
        r.totals[2], r.fails[9], r.fails[2], r.fails[7], r.fails[8]
    );
    r
}

fn main() -> ExitCode {
    run_sec_diff().exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sec_diff_suite_has_zero_failures() {
        let r = run_sec_diff();
        assert_eq!(
            r.totals,
            [bench::REQ_B430.len() + 1, RESP_SAMPLE.len() + 1, CHUNKED_SAMPLE.len() + 1, 16, 12]
        );
        assert!(!r.has_failures() && r.exit_code() == ExitCode::SUCCESS, "failures: {r:?}");
    }
    #[test]
    fn sec_diff_report_flags_nonzero_failure_counters() {
        let clean = SecDiffReport { totals: [431, 200, 50, 16, 12], fails: [0; 10] };
        assert!(!clean.has_failures() && clean.exit_code() == ExitCode::SUCCESS);
        for i in 0..10 {
            let mut f = clean;
            f.fails[i] = 1;
            assert!(f.has_failures() && f.exit_code() == ExitCode::FAILURE);
        }
    }
}
