#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::span::{self, Request, Response};
use marbhttp_header_secure::{
    validate_method, validate_preparsed_request_headers, validate_preparsed_response_headers,
    validate_request_headers_strict, validate_response_headers, Header, SecureConfig, Span,
};

fuzz_target!(|data: &[u8]| {
    let cfg = SecureConfig::default();

    // 1. Direct validation on headers parsed from a request buffer
    let mut req = Request::default();
    if span::parse_request(data, &mut req).is_ok() {
        let _ = validate_method(data, req.method, &cfg);
        let hdrs = req.headers_slice();
        let r_strict = validate_request_headers_strict(
            data,
            hdrs,
            &cfg,
            Some(req.path),
            req.version,
            Some(req.method),
        );
        let r_preparsed = validate_preparsed_request_headers(
            data,
            hdrs,
            &cfg,
            Some(req.path),
            req.version,
            Some(req.method),
        );
        if let Ok(meta) = r_strict {
            if let Some(h) = meta.host {
                assert!((h.off as usize) + (h.len as usize) <= data.len());
            }
            if let Some(u) = meta.upgrade {
                assert!((u.off as usize) + (u.len as usize) <= data.len());
            }
            if let Some(cl) = meta.content_length {
                assert!(cl <= cfg.max_content_length);
            }
            assert!(
                r_preparsed.is_ok(),
                "preparsed request validator rejected what strict accepted"
            );
        }
    }

    // 2. Direct validation on headers parsed from a response buffer
    let mut resp = Response::default();
    if span::parse_response(data, &mut resp).is_ok() {
        let hdrs = resp.headers_slice();
        let r_resp = validate_response_headers(data, hdrs, &cfg, resp.version, Some(resp.code));
        let r_resp_preparsed =
            validate_preparsed_response_headers(data, hdrs, &cfg, resp.version, Some(resp.code));
        if let Ok(meta) = r_resp {
            if let Some(cl) = meta.content_length {
                assert!(cl <= cfg.max_content_length);
            }
            assert!(
                r_resp_preparsed.is_ok(),
                "preparsed response validator rejected what strict accepted"
            );
        }
    }

    // 3. Direct validation on arbitrary untrusted spans carved directly from fuzz bytes
    if data.len() >= 4 {
        let mut raw_headers = Vec::new();
        let mut i = 0usize;
        while i + 4 <= data.len() && raw_headers.len() < 16 {
            let n_off = (data[i] as usize) % data.len();
            let n_len = (data[i + 1] as usize) % (data.len() - n_off + 1);
            let v_off = (data[i + 2] as usize) % data.len();
            let v_len = (data[i + 3] as usize) % (data.len() - v_off + 1);
            raw_headers.push(Header {
                name: Span {
                    off: n_off as u32,
                    len: n_len as u32,
                },
                value: Span {
                    off: v_off as u32,
                    len: v_len as u32,
                },
            });
            i += 4;
        }
        let version = data[0] & 1;
        let status = 100 + ((data[1] as u16) % 500);
        let _ = validate_request_headers_strict(data, &raw_headers, &cfg, None, version, None);
        let _ = validate_response_headers(data, &raw_headers, &cfg, version, Some(status));
    }
});
