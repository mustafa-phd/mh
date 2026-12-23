#![no_main]

use libfuzzer_sys::fuzz_target;
use marbhttp_body::{decode_chunked_with_trailers, parse_chunk_size_line, BodyConfig};
use marbhttp_body_secure::{
    decode_secure_chunked_in_place, decode_secure_chunked_with_trailers, decode_secure_cl, Framing, InPlaceStep, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureClDecoder,
    SecureCloseDelimitedDecoder, SecureInPlaceChunkedDecoder, Step,
};
use marbhttp_header::span::{self, Error, ParseCursor, Request, Response, SecureConfig, SecureResponseStatus, SecureStatus};
use marbhttp_header::{lazy, Status, EMPTY_HEADER};
use marbhttp_header_secure::{validate_method, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, validate_response_headers, Header, Span};

/// Shared split-prefix loop for resumable request/response differential checks.
fn run_splits<R>(d: &[u8], init: R, inc: impl Fn(&R) -> bool, mut f: impl FnMut(&[u8]) -> R) -> R {
    let ks: Vec<usize> = if d.len() <= 512 {
        (1..=d.len()).collect()
    } else {
        let p1 = (d[0] as usize) % d.len();
        vec![p1.max(1), (p1 + (d[1] as usize) % (d.len() - p1).max(1)).max(1), d.len()]
    };
    ks.into_iter()
        .find_map(|k| {
            let r = f(&d[..k]);
            (!inc(&r)).then_some(r)
        })
        .unwrap_or(init)
}

fn eq_resp(a: &Response, b: &Response) {
    assert_eq!((a.version, a.code, a.reason, a.count, a.headers_slice()), (b.version, b.code, b.reason, b.count, b.headers_slice()));
}

fn fuzz_parse_request(data: &[u8]) {
    let (mut out, mut out2) = (Request::default(), Request::default());
    if let Ok(n) = span::parse_request(data, &mut out) {
        assert!(n <= data.len() && out.count <= out.headers.len());
        for h in out.headers_slice() {
            assert!((h.name.off + h.name.len) as usize <= data.len() && (h.value.off + h.value.len) as usize <= data.len());
        }
        assert_eq!(span::parse_request(data, &mut out2), Ok(n));
        assert_eq!((out.count, out.headers_slice()), (out2.count, out2.headers_slice()));
    }
}

fn fuzz_parse_request_secure(data: &[u8]) {
    let mut out = Request::default();
    if let Ok(SecureStatus::Complete(o)) = span::parse_request_secure_default(data, &mut out) {
        let mut plain = Request::default();
        assert_eq!((o.consumed, o.header_count), (span::parse_request(data, &mut plain).expect("secure accepted what the parser rejects"), plain.count));
        for sp in [o.host, o.upgrade].into_iter().flatten() {
            assert!((sp.off + sp.len) as usize <= data.len());
        }
        assert!(o.content_length.is_none_or(|cl| cl <= i64::MAX as u64));
    }
}

fn fuzz_parse_request_resume(data: &[u8]) {
    let (mut one, mut out, mut cur) = (Request::default(), Request::default(), ParseCursor::default());
    let one_shot = span::parse_request(data, &mut one);
    let res = run_splits(data, Err(Error::Incomplete), |r| *r == Err(Error::Incomplete), |s| span::parse_request_resume(s, &mut out, &mut cur));
    assert_eq!(one_shot, res);
    if one_shot.is_ok() {
        assert_eq!((one.count, one.headers_slice()), (out.count, out.headers_slice()));
    }
}

fn fuzz_parse_head_lazy(data: &[u8]) {
    if let Ok((head, n)) = lazy::parse_head(data) {
        let he = head.headers_end as usize;
        assert!(head.headers_start <= head.headers_end && (n == he + 2 || n == he + 1));
        let mut out = Request::default();
        if let Ok(m) = span::parse_request(data, &mut out) {
            assert_eq!(n, m);
            let mut seen: Vec<Vec<u8>> = Vec::new();
            for h in out.headers_slice() {
                let name = h.name.as_slice(data);
                let lower: Vec<u8> = name.iter().map(u8::to_ascii_lowercase).collect();
                if !seen.contains(&lower) {
                    seen.push(lower);
                    assert_eq!(lazy::get_header(data, &head, name).expect("lazy lookup lost a parsed header"), h.value);
                }
            }
        }
    }
}

fn fuzz_parse_chunk_size(data: &[u8]) {
    if let Ok((_, consumed)) = parse_chunk_size_line(data, 0, &BodyConfig::default()) {
        assert!(consumed > 0 && consumed <= data.len());
    }
}

fn fuzz_parse_headers(data: &[u8]) {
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
}

fn fuzz_parse_response(data: &[u8]) {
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
        (Ok(Status::Partial), Err(Error::Incomplete)) | (Err(_), Err(Error::Invalid | Error::TooManyHeaders)) => {}
        (a, b) => panic!("response parity mismatch: {a:?} vs {b:?}"),
    }
}

fn fuzz_parse_response_resume(data: &[u8]) {
    let (mut o1, mut o2, mut c) = (Response::default(), Response::default(), ParseCursor::default());
    let (s1, r1) = (span::parse_response(data, &mut o1), run_splits(data, Err(Error::Incomplete), |r| *r == Err(Error::Incomplete), |s| span::parse_response_resume(s, &mut o2, &mut c)));
    assert_eq!(s1, r1);
    if s1.is_ok() {
        eq_resp(&o1, &o2);
    }
    let (cfg, mut a, mut b, mut sc) = (SecureConfig::default(), Response::default(), Response::default(), ParseCursor::default());
    let (s2, r2) = (
        span::parse_response_secure(data, &mut a, &cfg),
        run_splits(data, Ok(SecureResponseStatus::Partial), |r| matches!(r, Ok(SecureResponseStatus::Partial)), |s| span::parse_response_secure_resume(s, &mut b, &mut sc, &cfg)),
    );
    assert_eq!(s2, r2);
    if matches!(s2, Ok(SecureResponseStatus::Complete(_))) {
        eq_resp(&a, &b);
    }
}

fn fuzz_validate_headers_secure(data: &[u8]) {
    let (cfg, mut req, mut resp) = (SecureConfig::default(), Request::default(), Response::default());
    if span::parse_request(data, &mut req).is_ok() {
        let (_m, h) = (validate_method(data, req.method, &cfg), req.headers_slice());
        let r_strict = validate_request_headers_strict(data, h, &cfg, Some(req.path), req.version, Some(req.method));
        let r_pre = validate_preparsed_request_headers(data, h, &cfg, Some(req.path), req.version, Some(req.method));
        assert_eq!(r_strict, r_pre);
        if let Ok(m) = r_strict {
            for sp in [m.host, m.upgrade].into_iter().flatten() {
                assert!((sp.off + sp.len) as usize <= data.len());
            }
            assert!(m.content_length.is_none_or(|cl| cl <= cfg.max_content_length));
        }
    }
    if span::parse_response(data, &mut resp).is_ok() {
        let h = resp.headers_slice();
        let r_resp = validate_response_headers(data, h, &cfg, resp.version, Some(resp.code));
        let r_pre = validate_preparsed_response_headers(data, h, &cfg, resp.version, Some(resp.code));
        assert_eq!(r_resp, r_pre);
        if let Ok(m) = r_resp {
            assert!(m.content_length.is_none_or(|cl| cl <= cfg.max_content_length));
        }
    }
    if data.len() >= 4 {
        let raw: Vec<_> = data
            .as_chunks::<4>()
            .0
            .iter()
            .take(16)
            .map(|c| {
                let (no, vo) = ((c[0] as usize) % data.len(), (c[2] as usize) % data.len());
                Header { name: Span { off: no as u32, len: ((c[1] as usize) % (data.len() - no + 1)) as u32 }, value: Span { off: vo as u32, len: ((c[3] as usize) % (data.len() - vo + 1)) as u32 } }
            })
            .collect();
        let _ = (validate_request_headers_strict(data, &raw, &cfg, None, data[0] & 1, None), validate_response_headers(data, &raw, &cfg, data[0] & 1, Some(100 + ((data[1] as u16) % 500))));
    }
}

fn pull<D>(
    dec: &mut D, data: &[u8], cap: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, SecureBodyError>, fin: impl FnOnce(&mut D) -> Result<(), SecureBodyError>,
) -> Result<(Vec<u8>, Vec<u8>, usize), SecureBodyError> {
    let (mut pos, mut avail, mut body) = (0, cap.min(data.len()), Vec::new());
    loop {
        match step(dec, &data[pos..avail])? {
            Step::Data { data: c, consumed } => {
                body.extend_from_slice(c);
                pos += consumed;
            }
            Step::End { trailers, consumed } => {
                fin(dec)?;
                return Ok((body, trailers.to_vec(), pos + consumed));
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                if avail < data.len() {
                    avail = (avail + cap).min(data.len());
                } else if consumed == 0 || pos >= data.len() {
                    return Err(SecureBodyError::Incomplete);
                }
            }
        }
    }
}

fn fuzz_decode_body_secure(data: &[u8]) {
    let (scfg, full, mut eb, mut ip, mut ips) = (SecureBodyConfig::default(), data.len().max(1), Vec::new(), data.to_vec(), data.to_vec());
    let eager = decode_secure_chunked_with_trailers(data, &scfg, |s| eb.extend_from_slice(s)).map(|d| (eb, d.trailers.to_vec(), d.consumed));
    let (mut d1, mut d2, mut du) = (SecureChunkedDecoder::new(scfg), SecureChunkedDecoder::new(scfg), SecureBodyDecoder::new(Framing::Chunked, scfg).unwrap());
    let ip_res = decode_secure_chunked_in_place(&mut ip, &scfg).map(|d| (d.body(&ip).to_vec(), d.trailers(&ip).to_vec(), d.consumed));
    let ips_res = match SecureInPlaceChunkedDecoder::new(scfg).step(&mut ips) {
        Ok(InPlaceStep::End { written, consumed, trailers_start, trailers_end }) => Ok((ips[..written].to_vec(), ips[trailers_start..trailers_end].to_vec(), consumed)),
        Ok(InPlaceStep::Incomplete { .. }) => Err(SecureBodyError::Incomplete),
        Err(e) => Err(e),
    };
    for o in [
        pull(&mut d1, data, full, SecureChunkedDecoder::step, |d| d.finish_eof()),
        pull(&mut d2, data, 7, SecureChunkedDecoder::step, |d| d.finish_eof()),
        pull(&mut du, data, full, SecureBodyDecoder::step, |d| d.finish_eof()),
        ip_res,
        ips_res,
    ] {
        assert_eq!(eager, o);
    }
    if let Ok((sb, st, sc)) = eager {
        let mut nb = Vec::new();
        let n = decode_chunked_with_trailers(data, &BodyConfig::default(), |s| nb.extend_from_slice(s)).unwrap();
        assert_eq!((nb, n.trailers, n.consumed), (sb, st.as_slice(), sc));
    }
    let (cl, mut cp) = (data.len() as u64, SecureClDecoder::new(data.len() as u64, scfg).unwrap());
    let (co, _, p) = pull(&mut cp, data, full, SecureClDecoder::step, |_| Ok(())).unwrap();
    assert_eq!((co.as_slice(), p), (decode_secure_cl(data, cl, &scfg).unwrap(), data.len()));
    let mut cd = SecureCloseDelimitedDecoder::new(scfg);
    let _ = (cd.step(data), cd.finish_eof());
    if let Ok(mut u) = SecureBodyDecoder::new(Framing::ContentLength(cl), scfg) {
        let _ = (u.step(data), u.reset(Framing::CloseDelimited), u.step(data), u.finish_eof());
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    match sel % 10 {
        0 => fuzz_parse_request(rest),
        1 => fuzz_parse_request_secure(rest),
        2 => fuzz_parse_request_resume(rest),
        3 => fuzz_parse_head_lazy(rest),
        4 => fuzz_parse_chunk_size(rest),
        5 => fuzz_parse_headers(rest),
        6 => fuzz_parse_response(rest),
        7 => fuzz_parse_response_resume(rest),
        8 => fuzz_validate_headers_secure(rest),
        _ => fuzz_decode_body_secure(rest),
    }
});
