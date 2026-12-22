#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{
    self, Error, ParseCursor, Response, SecureConfig, SecureResponseStatus,
};

fn snapshot(out: &Response) -> Vec<(u32, u32, u32, u32)> {
    out.headers[..out.count]
        .iter()
        .map(|h| (h.name.off, h.name.len, h.value.off, h.value.len))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    // 1. Normal response resume vs one-shot
    let mut one = Response::default();
    let one_shot = span::parse_response(data, &mut one);
    let mut out = Response::default();
    let mut cursor = ParseCursor::default();
    let mut result = Err(Error::Incomplete);
    if data.len() <= 512 {
        for k in 1..=data.len() {
            result = span::parse_response_resume(&data[..k], &mut out, &mut cursor);
            if result != Err(Error::Incomplete) {
                break;
            }
        }
    } else {
        let p1 = (data[0] as usize) % data.len();
        let p2 = p1 + ((data[1] as usize) % (data.len() - p1).max(1));
        for k in [p1.max(1), p2.max(1), data.len()] {
            result = span::parse_response_resume(&data[..k], &mut out, &mut cursor);
            if result != Err(Error::Incomplete) {
                break;
            }
        }
    }
    match (one_shot, result) {
        (Ok(n), Ok(m)) => {
            assert_eq!(n, m);
            assert_eq!(one.version, out.version);
            assert_eq!(one.code, out.code);
            assert_eq!(one.reason, out.reason);
            assert_eq!(one.count, out.count);
            assert_eq!(snapshot(&one), snapshot(&out));
        }
        (Err(e1), Err(e2)) => assert_eq!(e1, e2),
        (a, b) => panic!("response one-shot {a:?} != resumed {b:?}"),
    }

    // 2. Secure response resume vs one-shot
    let cfg = SecureConfig::default();
    let mut sec_one = Response::default();
    let sec_one_shot = span::parse_response_secure(data, &mut sec_one, &cfg);
    let mut sec_out = Response::default();
    let mut sec_cursor = ParseCursor::default();
    let mut sec_result = Ok(SecureResponseStatus::Partial);
    if data.len() <= 512 {
        for k in 1..=data.len() {
            sec_result =
                span::parse_response_secure_resume(&data[..k], &mut sec_out, &mut sec_cursor, &cfg);
            if !matches!(sec_result, Ok(SecureResponseStatus::Partial)) {
                break;
            }
        }
    } else {
        let p1 = (data[0] as usize) % data.len();
        let p2 = p1 + ((data[1] as usize) % (data.len() - p1).max(1));
        for k in [p1.max(1), p2.max(1), data.len()] {
            sec_result =
                span::parse_response_secure_resume(&data[..k], &mut sec_out, &mut sec_cursor, &cfg);
            if !matches!(sec_result, Ok(SecureResponseStatus::Partial)) {
                break;
            }
        }
    }
    assert_eq!(sec_one_shot, sec_result);
    if matches!(sec_one_shot, Ok(SecureResponseStatus::Complete(_))) {
        assert_eq!(sec_one.version, sec_out.version);
        assert_eq!(sec_one.code, sec_out.code);
        assert_eq!(sec_one.reason, sec_out.reason);
        assert_eq!(sec_one.count, sec_out.count);
        assert_eq!(snapshot(&sec_one), snapshot(&sec_out));
    }
});
