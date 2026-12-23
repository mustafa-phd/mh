#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Error, ParseCursor, Response, SecureConfig, SecureResponseStatus};

fn run_splits<R>(d: &[u8], init: R, inc: impl Fn(&R) -> bool, mut f: impl FnMut(&[u8]) -> R) -> R {
    let ks: Vec<usize> = if d.len() <= 512 {
        (1..=d.len()).collect()
    } else {
        let p1 = (d[0] as usize) % d.len();
        vec![p1.max(1), (p1 + (d[1] as usize) % (d.len() - p1).max(1)).max(1), d.len()]
    };
    ks.into_iter()
        .find_map(|k| {
            let r = f(&d[..k]);
            (!inc(&r)).then_some(r)
        })
        .unwrap_or(init)
}
fn eq_resp(a: &Response, b: &Response) {
    assert_eq!((a.version, a.code, a.reason, a.count, a.headers_slice()), (b.version, b.code, b.reason, b.count, b.headers_slice()));
}

fuzz_target!(|data: &[u8]| {
    let (mut o1, mut o2, mut c) = (Response::default(), Response::default(), ParseCursor::default());
    let (s1, r1) = (span::parse_response(data, &mut o1), run_splits(data, Err(Error::Incomplete), |r| *r == Err(Error::Incomplete), |s| span::parse_response_resume(s, &mut o2, &mut c)));
    assert_eq!(s1, r1);
    if s1.is_ok() {
        eq_resp(&o1, &o2);
    }
    let (cfg, mut a, mut b, mut sc) = (SecureConfig::default(), Response::default(), Response::default(), ParseCursor::default());
    let (s2, r2) = (
        span::parse_response_secure(data, &mut a, &cfg),
        run_splits(data, Ok(SecureResponseStatus::Partial), |r| matches!(r, Ok(SecureResponseStatus::Partial)), |s| span::parse_response_secure_resume(s, &mut b, &mut sc, &cfg)),
    );
    assert_eq!(s2, r2);
    if matches!(s2, Ok(SecureResponseStatus::Complete(_))) {
        eq_resp(&a, &b);
    }
});
