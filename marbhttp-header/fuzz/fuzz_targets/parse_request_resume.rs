#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Error, ParseCursor, Request};

fuzz_target!(|data: &[u8]| {
    let (mut one, mut out, mut cur) = (Request::default(), Request::default(), ParseCursor::default());
    let one_shot = span::parse_request(data, &mut one);
    let mut res = Err(Error::Incomplete);
    if data.len() <= 512 {
        for k in 1..=data.len() {
            res = span::parse_request_resume(&data[..k], &mut out, &mut cur);
            if res != Err(Error::Incomplete) {
                break;
            }
        }
    } else {
        let p1 = (data[0] as usize) % data.len();
        let p2 = p1 + ((data[1] as usize) % (data.len() - p1).max(1));
        for k in [p1.max(1), p2.max(1), data.len()] {
            res = span::parse_request_resume(&data[..k], &mut out, &mut cur);
            if res != Err(Error::Incomplete) {
                break;
            }
        }
    }
    assert_eq!(one_shot, res);
    if one_shot.is_ok() {
        assert_eq!((one.count, one.headers_slice()), (out.count, out.headers_slice()));
    }
});
