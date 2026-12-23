#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::lazy;
use marbhttp_header::span::{self, Request};

fuzz_target!(|data: &[u8]| {
    if let Ok((head, n)) = lazy::parse_head(data) {
        let he = head.headers_end as usize;
        assert!(head.headers_start <= head.headers_end);
        assert!(n == he + 2 || n == he + 1);
        let mut out = Request::default();
        if let Ok(m) = span::parse_request(data, &mut out) {
            assert_eq!(n, m);
            let mut seen: Vec<Vec<u8>> = Vec::new();
            for h in &out.headers[..out.count as usize] {
                let name = &data[h.name.off as usize..(h.name.off + h.name.len) as usize];
                let lower: Vec<u8> = name.iter().map(|b| b.to_ascii_lowercase()).collect();
                if seen.contains(&lower) {
                    continue;
                }
                seen.push(lower);
                let v =
                    lazy::get_header(data, &head, name).expect("lazy lookup lost a parsed header");
                assert_eq!((v.off, v.len), (h.value.off, h.value.len));
            }
        }
    }
});
