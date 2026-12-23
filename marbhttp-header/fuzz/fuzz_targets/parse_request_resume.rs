#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Error, ParseCursor, Request};

fn snapshot(out: &Request) -> Vec<(u32, u32, u32, u32)> {
    out.headers[..out.count as usize]
        .iter()
        .map(|h| (h.name.off, h.name.len, h.value.off, h.value.len))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let mut one = Request::default();
    let one_shot = span::parse_request(data, &mut one);
    let mut out = Request::default();
    let mut cursor = ParseCursor::default();
    let mut result = Err(Error::Incomplete);
    if data.len() <= 512 {
        for k in 1..=data.len() {
            result = span::parse_request_resume(&data[..k], &mut out, &mut cursor);
            if result != Err(Error::Incomplete) {
                break;
            }
        }
    } else {
        let p1 = (data[0] as usize) % data.len();
        let p2 = p1 + ((data[1] as usize) % (data.len() - p1).max(1));
        for k in [p1.max(1), p2.max(1), data.len()] {
            result = span::parse_request_resume(&data[..k], &mut out, &mut cursor);
            if result != Err(Error::Incomplete) {
                break;
            }
        }
    }
    match (one_shot, result) {
        (Ok(n), Ok(m)) => {
            assert_eq!(n, m);
            assert_eq!(one.count, out.count);
            assert_eq!(snapshot(&one), snapshot(&out));
        }
        (Err(e1), Err(e2)) => assert_eq!(e1, e2),
        (a, b) => panic!("one-shot {a:?} != resumed {b:?}"),
    }
});
