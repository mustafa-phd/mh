#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Error, ParseCursor, Request};
macro_rules! def { ($($i:item)*) => { $($i)* }; }
def! {
    fn run(data: &[u8]) {
        let (mut one, mut out, mut cur) = (Request::default(), Request::default(), ParseCursor::default());
        let one_shot = span::parse_request(data, &mut one);
        let ks: Vec<usize> = if data.len() <= 512 { (1..=data.len()).collect() } else { let p1 = (data[0] as usize) % data.len(); vec![p1.max(1), (p1 + (data[1] as usize) % (data.len() - p1).max(1)).max(1), data.len()] };
        let res = ks.into_iter().find_map(|k| match span::parse_request_resume(&data[..k], &mut out, &mut cur) { Err(Error::Incomplete) => None, r => Some(r) }).unwrap_or(Err(Error::Incomplete));
        assert_eq!(one_shot, res);
        if one_shot.is_ok() { assert_eq!((one.count, one.headers_slice()), (out.count, out.headers_slice())); }
    }
}
fuzz_target!(|data: &[u8]| run(data));
