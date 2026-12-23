#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Request, SecureStatus};
macro_rules! def { ($($i:item)*) => { $($i)* }; }
def! {
    fn run(data: &[u8]) {
        let mut out = Request::default();
        if let Ok(SecureStatus::Complete(o)) = span::parse_request_secure_default(data, &mut out) {
            let mut plain = Request::default();
            assert_eq!((o.consumed, o.header_count), (span::parse_request(data, &mut plain).expect("secure accepted what the parser rejects"), plain.count));
            for sp in [o.host, o.upgrade].into_iter().flatten() { assert!((sp.off + sp.len) as usize <= data.len()); }
            assert!(o.content_length.is_none_or(|cl| cl <= i64::MAX as u64));
        }
    }
}
fuzz_target!(|data: &[u8]| run(data));
