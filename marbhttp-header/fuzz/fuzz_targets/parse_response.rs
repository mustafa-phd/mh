#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut headers = [marbhttp_header::EMPTY_HEADER; 16];
    let mut res = marbhttp_header::Response::new(&mut headers);
    let _ = res.parse(data);
});
