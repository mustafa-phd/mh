#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_header::{span, Status, EMPTY_HEADER};

fuzz_target!(|data: &[u8]| {
    let (mut h1, mut h2, mut sh) = ([EMPTY_HEADER; 16], [EMPTY_HEADER; 16], [span::Header::default(); 16]);
    let mut req = marbhttp_header::Request::new(&mut h1);
    if let Ok(Status::Complete(n)) = req.parse(data) {
        if req.path.is_some_and(str::is_ascii) {
            let mut sreq = span::RequestN::<16>::default();
            assert_eq!(span::parse_request(data, &mut sreq), Ok(n));
            assert_eq!(sreq.count, req.headers.len());
            for (i, h) in req.headers.iter().enumerate() {
                assert_eq!(sreq.header_slice(data, i), (h.name.as_bytes(), h.value));
            }
        }
    }
    if let Ok(Status::Complete((n, hs))) = marbhttp_header::parse_headers(data, &mut h2) {
        assert_eq!(span::parse_headers(data, &mut sh), Ok((n, hs.len())));
        for (i, h) in hs.iter().enumerate() {
            assert_eq!((sh[i].name.as_slice(data), sh[i].value.as_slice(data)), (h.name.as_bytes(), h.value));
        }
    }
});
