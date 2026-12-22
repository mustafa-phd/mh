#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut headers = [marbhttp_header::EMPTY_HEADER; 16];
    let mut req = marbhttp_header::Request::new(&mut headers);
    let _ = req.parse(data);
    let mut headers2 = [marbhttp_header::EMPTY_HEADER; 16];
    let _ = marbhttp_header::parse_headers(data, &mut headers2);
});
