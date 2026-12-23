#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let (mut h1, mut h2) = ([marbhttp_header::EMPTY_HEADER; 16], [marbhttp_header::EMPTY_HEADER; 16]);
    let _ = (marbhttp_header::Request::new(&mut h1).parse(data), marbhttp_header::parse_headers(data, &mut h2));
});
