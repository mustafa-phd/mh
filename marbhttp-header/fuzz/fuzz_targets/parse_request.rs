#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Request};

fuzz_target!(|data: &[u8]| {
    let mut out = Request::default();
    if let Ok(n) = span::parse_request(data, &mut out) {
        assert!(n <= data.len());
        assert!((out.count as usize) <= out.headers.len());
        for h in &out.headers[..out.count as usize] {
            assert!((h.name.off + h.name.len) as usize <= data.len());
            assert!((h.value.off + h.value.len) as usize <= data.len());
        }
        let first: Vec<(u32, u32, u32, u32)> = out.headers[..out.count as usize]
            .iter()
            .map(|h| (h.name.off, h.name.len, h.value.off, h.value.len))
            .collect();
        let mut out2 = Request::default();
        let n2 =
            span::parse_request(data, &mut out2).expect("verdict changed between identical parses");
        assert_eq!(n, n2);
        assert_eq!(out.count, out2.count);
        let second: Vec<(u32, u32, u32, u32)> = out2.headers[..out2.count as usize]
            .iter()
            .map(|h| (h.name.off, h.name.len, h.value.off, h.value.len))
            .collect();
        assert_eq!(first, second);
    }
});
