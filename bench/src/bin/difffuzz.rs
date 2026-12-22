// http-garden-style differential fuzz (garden.sh itself needs Docker,
// which this VM does not have, and marb is a library, not a server,
// so this bin applies garden's mutation operators directly to the
// parser APIs: delete/replace/insert byte, insert meaningful byte,
// delete/duplicate header line, replace method).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { let mut x = self.0; x ^= x << 13; x ^= x >> 7; x ^= x << 17; self.0 = x; x }
    fn below(&mut self, n: usize) -> usize { (self.next() % (n as u64)) as usize }
    fn byte(&mut self) -> u8 { self.next() as u8 }
}
fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    match rng.below(7) {
        0 => { if !v.is_empty() { let i = rng.below(v.len()); v.remove(i); } }
        1 => { if !v.is_empty() { let i = rng.below(v.len()); v[i] = rng.byte(); } }
        2 => { let m: &[u8] = match rng.below(8) { 0 => b"\r\n", 1 => b"\r", 2 => b"\n", 3 => b"\x00", 4 => b":", 5 => b" ", 6 => b"\t", _ => b";" }; let i = rng.below(v.len() + 1); for (j, b) in m.iter().enumerate() { v.insert(i + j, *b); } }
        3 => { if !v.is_empty() { let i = rng.below(v.len() + 1); v.insert(i, rng.byte()); } }
        4 => {
            // delete a header line
            let mut lines: Vec<&[u8]> = v.split(|b| *b == b'\n').collect();
            if lines.len() > 3 { let i = 1 + rng.below(lines.len() - 2); lines.remove(i); v = lines.join(&b'\n'); }
        }
        5 => {
            // duplicate a header line
            let lines: Vec<&[u8]> = v.split(|b| *b == b'\n').collect();
            if lines.len() > 3 { let i = 1 + rng.below(lines.len() - 2); let mut out = Vec::new(); for (j, l) in lines.iter().enumerate() { out.extend_from_slice(l); out.push(b'\n'); if j == i { out.extend_from_slice(l); out.push(b'\n'); } } v = out; }
        }
        _ => {
            // replace method
            let ms: &[&[u8]] = &[b"GET", b"POST", b"FOO", b"DELETE", b"HEAD", b"XYZ"];
            if let Some(sp) = v.iter().position(|b| *b == b' ') { let mut out = ms[rng.below(ms.len())].to_vec(); out.extend_from_slice(&v[sp..]); v = out; }
        }
    }
    v
}
use std::process::ExitCode;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DiffFuzzReport {
    total: usize,
    agree: usize,
    unknown_diff: usize,
    secure_complete_but_normal_not: usize,
    bad_consumed: usize,
}

impl DiffFuzzReport {
    fn has_failures(&self) -> bool {
        self.unknown_diff > 0 || self.secure_complete_but_normal_not > 0 || self.bad_consumed > 0
    }

    fn exit_code(&self) -> ExitCode {
        if self.has_failures() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }
}

fn run_difffuzz(iterations: usize) -> DiffFuzzReport {
    // Normal is httparse-level now (token methods, tchar
    // names, URI-map paths), so every Normal-vs-httparse
    // verdict difference is unknown: there is no known-diff
    // class left to suppress, and keeping one would mask a
    // real regression.
    let seeds: Vec<&[u8]> = vec![
        b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
        b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n".as_slice(),
        b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html\r\nCookie: name=wookie\r\n\r\n".as_slice(),
        b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: a.com\r\nX_Bad: v\r\n\r\n".as_slice(),
    ];
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let mut report = DiffFuzzReport::default();
    let mut shown = 0usize;
    for _ in 0..iterations {
        let base = seeds[rng.below(seeds.len())];
        let mut buf = base.to_vec();
        for _ in 0..(1 + rng.below(3)) {
            buf = mutate(&mut rng, &buf);
        }
        report.total += 1;
        let mut out = marbhttp_header::span::Request::default();
        let marb = marbhttp_header::span::parse_request(&buf, &mut out);
        let mut hs = [httparse::EMPTY_HEADER; 48];
        let mut req = httparse::Request::new(&mut hs);
        let hp = req.parse(&buf);
        let mut out2 = marbhttp_header::span::Request::default();
        let sec = marbhttp_header::span::parse_request_secure_default(&buf, &mut out2);
        let marb_ok = marb.is_ok();
        let hp_ok = matches!(hp, Ok(httparse::Status::Complete(_)));
        if let Ok(n) = marb {
            if n > buf.len() {
                report.bad_consumed += 1;
            }
            // idempotence: re-parse the consumed head alone
            let mut o3 = marbhttp_header::span::Request::default();
            if marbhttp_header::span::parse_request(&buf[..n], &mut o3).is_err() {
                report.bad_consumed += 1;
            }
        }
        if matches!(sec, Ok(marbhttp_header::span::SecureStatus::Complete(_))) && !marb_ok {
            report.secure_complete_but_normal_not += 1;
        }
        if marb_ok == hp_ok {
            report.agree += 1;
        } else {
            report.unknown_diff += 1;
            if shown < 5 {
                shown += 1;
                println!(
                    "UNKNOWN-DIFF marb_ok={} hp={:?} sec_ok={} buf={:?}",
                    marb_ok,
                    hp.map(|s| matches!(s, httparse::Status::Complete(_))),
                    matches!(sec, Ok(marbhttp_header::span::SecureStatus::Complete(_))),
                    String::from_utf8_lossy(&buf)
                );
            }
        }
    }
    report
}

fn main() -> ExitCode {
    let report = run_difffuzz(20_000);
    println!(
        "total={} agree={} unknown_diff={} secure_complete_but_normal_not={} bad_consumed={}",
        report.total,
        report.agree,
        report.unknown_diff,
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
        let report = run_difffuzz(20_000);
        assert_eq!(report.total, 20_000);
        assert_eq!(report.agree, 20_000);
        assert!(!report.has_failures(), "unexpected difffuzz failures: {report:?}");
        assert_eq!(report.exit_code(), ExitCode::SUCCESS);
    }

    #[test]
    fn difffuzz_report_flags_nonzero_failure_counters() {
        let clean = DiffFuzzReport {
            total: 10,
            agree: 10,
            ..DiffFuzzReport::default()
        };
        assert!(!clean.has_failures());
        assert_eq!(clean.exit_code(), ExitCode::SUCCESS);

        for failing in [
            DiffFuzzReport {
                unknown_diff: 1,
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
