#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Request};
macro_rules! def { ($($i:item)*) => { $($i)* }; }
def! {
    fn run(data: &[u8]) {
        let (mut out, mut out2) = (Request::default(), Request::default());
        if let Ok(n) = span::parse_request(data, &mut out) {
            assert!(n <= data.len() && out.count <= out.headers.len());
            for h in out.headers_slice() { assert!((h.name.off + h.name.len) as usize <= data.len() && (h.value.off + h.value.len) as usize <= data.len()); }
            assert_eq!(span::parse_request(data, &mut out2), Ok(n));
            assert_eq!((out.count, out.headers_slice()), (out2.count, out2.headers_slice()));
        }
    }
}
fuzz_target!(|data: &[u8]| run(data));
