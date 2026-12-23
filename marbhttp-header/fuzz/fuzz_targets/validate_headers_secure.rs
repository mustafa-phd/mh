#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Request, Response};
use marbhttp_header_secure::*;

fuzz_target!(|data: &[u8]| {
    let (cfg, mut req, mut resp) = (SecureConfig::default(), Request::default(), Response::default());
    if span::parse_request(data, &mut req).is_ok() {
        let _ = validate_method(data, req.method, &cfg);
        let h = req.headers_slice();
        if let Ok(m) = validate_request_headers_strict(data, h, &cfg, Some(req.path), req.version, Some(req.method)) {
            for sp in [m.host, m.upgrade].into_iter().flatten() {
                assert!((sp.off + sp.len) as usize <= data.len());
            }
            if let Some(cl) = m.content_length {
                assert!(cl <= cfg.max_content_length);
            }
            assert!(validate_preparsed_request_headers(data, h, &cfg, Some(req.path), req.version, Some(req.method)).is_ok());
        }
    }
    if span::parse_response(data, &mut resp).is_ok() {
        let h = resp.headers_slice();
        if let Ok(m) = validate_response_headers(data, h, &cfg, resp.version, Some(resp.code)) {
            if let Some(cl) = m.content_length {
                assert!(cl <= cfg.max_content_length);
            }
            assert!(validate_preparsed_response_headers(data, h, &cfg, resp.version, Some(resp.code)).is_ok());
        }
    }
    if data.len() >= 4 {
        let raw: Vec<_> = data
            .chunks_exact(4)
            .take(16)
            .map(|c| {
                let (no, vo) = ((c[0] as usize) % data.len(), (c[2] as usize) % data.len());
                Header { name: Span { off: no as u32, len: ((c[1] as usize) % (data.len() - no + 1)) as u32 }, value: Span { off: vo as u32, len: ((c[3] as usize) % (data.len() - vo + 1)) as u32 } }
            })
            .collect();
        let _ = validate_request_headers_strict(data, &raw, &cfg, None, data[0] & 1, None);
        let _ = validate_response_headers(data, &raw, &cfg, data[0] & 1, Some(100 + ((data[1] as u16) % 500)));
    }
});
