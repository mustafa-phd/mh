#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let mut headers = [marbhttp_header::EMPTY_HEADER; 16];
    let _ = marbhttp_header::Response::new(&mut headers).parse(data);
});
