#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Request, SecureStatus};

fuzz_target!(|data: &[u8]| {
    let mut out = Request::default();
    if let Ok(SecureStatus::Complete(o)) = span::parse_request_secure_default(data, &mut out) {
        let mut plain = Request::default();
        let n =
            span::parse_request(data, &mut plain).expect("secure accepted what the parser rejects");
        assert_eq!(o.consumed, n);
        assert_eq!(o.header_count, plain.count as usize);
        if let Some(h) = o.host {
            assert!((h.off + h.len) as usize <= data.len());
        }
        if let Some(u) = o.upgrade {
            assert!((u.off + u.len) as usize <= data.len());
        }
        if let Some(cl) = o.content_length {
            assert!(cl <= i64::MAX as u64);
        }
    }
});
