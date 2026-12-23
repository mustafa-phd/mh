#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::{span, Status, EMPTY_HEADER};

fuzz_target!(|data: &[u8]| {
    let (mut headers, mut sresp) = ([EMPTY_HEADER; 16], span::ResponseN::<16>::default());
    let mut resp = marbhttp_header::Response::new(&mut headers);
    let (cr, sr) = (resp.parse(data), span::parse_response(data, &mut sresp));
    match (cr, sr) {
        (Ok(Status::Complete(n)), Ok(sn)) => {
            assert_eq!((n, resp.version, resp.code, resp.headers.len()), (sn, Some(sresp.version), Some(sresp.code), sresp.count));
            for (i, h) in resp.headers.iter().enumerate() {
                assert_eq!(sresp.header_slice(data, i), (h.name.as_bytes(), h.value));
            }
        }
        (Ok(Status::Partial), Err(span::Error::Incomplete)) | (Err(_), Err(span::Error::Invalid | span::Error::TooManyHeaders)) => {}
        (a, b) => panic!("response parity mismatch: {a:?} vs {b:?}"),
    }
});
