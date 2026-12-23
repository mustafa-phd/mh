#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Request, Response};
use marbhttp_header_secure::*;
macro_rules! def { ($($i:item)*) => { $($i)* }; }
def! {
    fn run(data: &[u8]) {
        let (cfg, mut req, mut resp) = (SecureConfig::default(), Request::default(), Response::default());
        if span::parse_request(data, &mut req).is_ok() {
            let (_m, h) = (validate_method(data, req.method, &cfg), req.headers_slice());
            let r_strict = validate_request_headers_strict(data, h, &cfg, Some(req.path), req.version, Some(req.method));
            let r_pre = validate_preparsed_request_headers(data, h, &cfg, Some(req.path), req.version, Some(req.method));
            assert_eq!(r_strict, r_pre);
            if let Ok(m) = r_strict {
                for sp in [m.host, m.upgrade].into_iter().flatten() { assert!((sp.off + sp.len) as usize <= data.len()); }
                assert!(m.content_length.is_none_or(|cl| cl <= cfg.max_content_length));
            }
        }
        if span::parse_response(data, &mut resp).is_ok() {
            let h = resp.headers_slice();
            let r_resp = validate_response_headers(data, h, &cfg, resp.version, Some(resp.code));
            let r_pre = validate_preparsed_response_headers(data, h, &cfg, resp.version, Some(resp.code));
            assert_eq!(r_resp, r_pre);
            if let Ok(m) = r_resp { assert!(m.content_length.is_none_or(|cl| cl <= cfg.max_content_length)); }
        }
        if data.len() >= 4 {
            let raw: Vec<_> = data.as_chunks::<4>().0.iter().take(16).map(|c| {
                let (no, vo) = ((c[0] as usize) % data.len(), (c[2] as usize) % data.len());
                Header { name: Span { off: no as u32, len: ((c[1] as usize) % (data.len() - no + 1)) as u32 }, value: Span { off: vo as u32, len: ((c[3] as usize) % (data.len() - vo + 1)) as u32 } }
            }).collect();
            let _ = (validate_request_headers_strict(data, &raw, &cfg, None, data[0] & 1, None), validate_response_headers(data, &raw, &cfg, data[0] & 1, Some(100 + ((data[1] as u16) % 500))));
        }
    }
}
fuzz_target!(|data: &[u8]| run(data));
