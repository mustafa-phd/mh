#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Request};

fuzz_target!(|data: &[u8]| {
    let (mut out, mut out2) = (Request::default(), Request::default());
    if let Ok(n) = span::parse_request(data, &mut out) {
        assert!(n <= data.len() && (out.count as usize) <= out.headers.len());
        for h in out.headers_slice() {
            assert!((h.name.off + h.name.len) as usize <= data.len());
            assert!((h.value.off + h.value.len) as usize <= data.len());
        }
        assert_eq!(span::parse_request(data, &mut out2), Ok(n));
        assert_eq!((out.count, out.headers_slice()), (out2.count, out2.headers_slice()));
    }
});
