#![no_main]

use libfuzzer_sys::fuzz_target;
use marbhttp_body::{decode_chunked_with_trailers, parse_chunk_size_line, BodyConfig};
use marbhttp_body_secure::{
    decode_secure_chunked_in_place, decode_secure_chunked_with_trailers, decode_secure_cl, Framing, InPlaceStep, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureClDecoder,
    SecureCloseDelimitedDecoder, SecureInPlaceChunkedDecoder, Step,
};
use marbhttp_header::range::{coalesce_byte_ranges, parse_byte_ranges_into, parse_range_header, resolve_byte_ranges, resolve_byte_ranges_coalesced, ByteRangeSpec, ContentRange, ResolvedByteRange};
use marbhttp_header::span::{self, Error, ParseCursor, Request, Response, SecureConfig, SecureResponseStatus, SecureStatus};
use marbhttp_header::{lazy, Status, EMPTY_HEADER};
use marbhttp_header_secure::{validate_method, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, validate_response_headers, Header, Span};

macro_rules! def_items { ($($it:item)*) => { $($it)* }; }

def_items! {
    /// Shared split-prefix loop for resumable request/response differential checks.
    fn run_splits<R>(d: &[u8], init: R, inc: impl Fn(&R) -> bool, mut f: impl FnMut(&[u8]) -> R) -> R {
        let ks: Vec<usize> = if d.len() <= 512 { (1..=d.len()).collect() } else { let p1 = (d[0] as usize) % d.len(); vec![p1.max(1), (p1 + (d[1] as usize) % (d.len() - p1).max(1)).max(1), d.len()] };
        ks.into_iter().find_map(|k| { let r = f(&d[..k]); (!inc(&r)).then_some(r) }).unwrap_or(init)
    }
    fn chk_spans(d: &[u8], s: impl IntoIterator<Item = Option<Span>>) { for sp in s.into_iter().flatten() { assert!((sp.off + sp.len) as usize <= d.len()); } }
    fn eq_req(a: &Request, b: &Request) { assert_eq!((a.count, a.headers_slice()), (b.count, b.headers_slice())); }
    fn eq_resp(a: &Response, b: &Response) { assert_eq!((a.version, a.code, a.reason, a.count, a.headers_slice()), (b.version, b.code, b.reason, b.count, b.headers_slice())); }
    macro_rules! chk_resume {
        ($data:expr, $T:ty, $init:expr, $inc:expr, $ok:expr, $eq:ident, $one:expr, $res:expr) => {{
            let (mut a, mut b, mut c) = (<$T>::default(), <$T>::default(), ParseCursor::default());
            let (s1, r1) = (($one)(&mut a), run_splits($data, $init, $inc, |s| ($res)(s, &mut b, &mut c)));
            assert_eq!(s1, r1); if ($ok)(&s1) { $eq(&a, &b); }
        }};
    }
    fn fuzz_parse_request(data: &[u8]) {
        let (mut out, mut out2) = (Request::default(), Request::default());
        if let Ok(n) = span::parse_request(data, &mut out) {
            assert!(n <= data.len() && out.count <= out.headers.len());
            for h in out.headers_slice() { chk_spans(data, [Some(h.name), Some(h.value)]); }
            assert_eq!(span::parse_request(data, &mut out2), Ok(n)); eq_req(&out, &out2);
        }
    }
    fn cfg_from_byte(flags: u8) -> SecureConfig {
        let mut c = SecureConfig::default();
        if flags & 1 != 0 { c = c.with_strict_no_underscores(false); }
        if flags & 2 != 0 { c = c.with_allow_te_list(true); }
        if flags & 4 != 0 { c = c.with_strict_crlf(false); }
        if flags & 8 != 0 { c = c.with_allow_any_method(true); }
        if flags & 16 != 0 { c = c.with_allow_spaces_after_header_name_in_responses(true); }
        if flags & 32 != 0 { c = c.with_allow_relaxed_header_values(true); }
        if flags & 64 != 0 { c = c.with_max_headers(8).with_max_value(64); }
        c
    }
    fn fuzz_parse_request_secure(data: &[u8]) {
        let (mut out, mut plain) = (Request::default(), Request::default());
        if let Ok(SecureStatus::Complete(o)) = span::parse_request_secure_default(data, &mut out) {
            assert_eq!((o.consumed, o.header_count), (span::parse_request(data, &mut plain).expect("secure accepted what the parser rejects"), plain.count));
            chk_spans(data, [o.host, o.upgrade]); assert!(o.content_length.is_none_or(|cl| cl <= i64::MAX as u64));
        }
        if let Some((&flags, rest)) = data.split_first() {
            let cfg = cfg_from_byte(flags);
            chk_resume!(rest, Request, Ok(SecureStatus::Partial), |r| matches!(r, Ok(SecureStatus::Partial)), |r: &Result<_, _>| matches!(r, Ok(SecureStatus::Complete(_))), eq_req, |o| span::parse_request_secure(rest, o, &cfg), |s, o, c| span::parse_request_secure_resume(s, o, c, &cfg));
        }
    }
    fn fuzz_parse_request_resume(data: &[u8]) {
        chk_resume!(data, Request, Err(Error::Incomplete), |r| *r == Err(Error::Incomplete), Result::is_ok, eq_req, |o| span::parse_request(data, o), span::parse_request_resume);
    }
    fn fuzz_parse_head_lazy(data: &[u8]) {
        if let Ok((head, n)) = lazy::parse_head(data) {
            let (he, mut out) = (head.headers_end as usize, Request::default());
            assert!(head.headers_start <= head.headers_end && (n == he + 2 || n == he + 1));
            if let Ok(m) = span::parse_request(data, &mut out) {
                assert_eq!(n, m);
                let mut seen: Vec<Vec<u8>> = Vec::new();
                for h in out.headers_slice() {
                    let (name, lower) = (h.name.as_slice(data), h.name.as_slice(data).iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>());
                    if !seen.contains(&lower) { seen.push(lower); assert_eq!(lazy::get_header(data, &head, name).expect("lazy lookup lost a parsed header"), h.value); }
                }
            }
        }
    }
    fn fuzz_parse_chunk_size(data: &[u8]) { if let Ok((_, consumed)) = parse_chunk_size_line(data, 0, &BodyConfig::default()) { assert!(consumed > 0 && consumed <= data.len()); } }
    fn fuzz_parse_headers(data: &[u8]) {
        let (mut h1, mut h2, mut sh) = ([EMPTY_HEADER; 16], [EMPTY_HEADER; 16], [span::Header::default(); 16]);
        let mut req = marbhttp_header::Request::new(&mut h1);
        if let Ok(Status::Complete(n)) = req.parse(data) {
            if req.path.is_some_and(str::is_ascii) {
                let mut sreq = span::RequestN::<16>::default();
                assert_eq!((span::parse_request(data, &mut sreq), sreq.count), (Ok(n), req.headers.len()));
                for (i, h) in req.headers.iter().enumerate() { assert_eq!(sreq.header_slice(data, i), (h.name.as_bytes(), h.value)); }
            }
        }
        if let Ok(Status::Complete((n, hs))) = marbhttp_header::parse_headers(data, &mut h2) {
            assert_eq!(span::parse_headers(data, &mut sh), Ok((n, hs.len())));
            for (i, h) in hs.iter().enumerate() { assert_eq!((sh[i].name.as_slice(data), sh[i].value.as_slice(data)), (h.name.as_bytes(), h.value)); }
        }
    }
    fn fuzz_parse_response(data: &[u8]) {
        let (mut headers, mut sresp) = ([EMPTY_HEADER; 16], span::ResponseN::<16>::default());
        let mut resp = marbhttp_header::Response::new(&mut headers);
        match (resp.parse(data), span::parse_response(data, &mut sresp)) {
            (Ok(Status::Complete(n)), Ok(sn)) => {
                assert_eq!((n, resp.version, resp.code, resp.headers.len()), (sn, Some(sresp.version), Some(sresp.code), sresp.count));
                for (i, h) in resp.headers.iter().enumerate() { assert_eq!(sresp.header_slice(data, i), (h.name.as_bytes(), h.value)); }
            }
            (Ok(Status::Partial), Err(Error::Incomplete)) | (Err(_), Err(Error::Invalid | Error::TooManyHeaders)) => {}
            (a, b) => panic!("response parity mismatch: {a:?} vs {b:?}"),
        }
    }
    fn fuzz_parse_response_resume(data: &[u8]) {
        let cfg = SecureConfig::default();
        chk_resume!(data, Response, Err(Error::Incomplete), |r| *r == Err(Error::Incomplete), Result::is_ok, eq_resp, |o| span::parse_response(data, o), span::parse_response_resume);
        chk_resume!(data, Response, Ok(SecureResponseStatus::Partial), |r| matches!(r, Ok(SecureResponseStatus::Partial)), |r: &Result<_, _>| matches!(r, Ok(SecureResponseStatus::Complete(_))), eq_resp, |o| span::parse_response_secure(data, o, &cfg), |s, o, c| span::parse_response_secure_resume(s, o, c, &cfg));
    }
    fn fuzz_validate_headers_secure(data: &[u8]) {
        let (cfg, mut req, mut resp) = (SecureConfig::default(), Request::default(), Response::default());
        if span::parse_request(data, &mut req).is_ok() {
            let (_m, h) = (validate_method(data, req.method, &cfg), req.headers_slice());
            let r = validate_request_headers_strict(data, h, &cfg, Some(req.path), req.version, Some(req.method));
            assert_eq!(r, validate_preparsed_request_headers(data, h, &cfg, Some(req.path), req.version, Some(req.method)));
            if let Ok(m) = r { chk_spans(data, [m.host, m.upgrade]); assert!(m.content_length.is_none_or(|cl| cl <= cfg.max_content_length)); }
        }
        if span::parse_response(data, &mut resp).is_ok() {
            let h = resp.headers_slice();
            let r = validate_response_headers(data, h, &cfg, resp.version, Some(resp.code));
            assert_eq!(r, validate_preparsed_response_headers(data, h, &cfg, resp.version, Some(resp.code)));
            if let Ok(m) = r { assert!(m.content_length.is_none_or(|cl| cl <= cfg.max_content_length)); }
        }
        if data.len() >= 4 {
            let raw: Vec<_> = data.as_chunks::<4>().0.iter().take(16).map(|c| {
                let (no, vo) = ((c[0] as usize) % data.len(), (c[2] as usize) % data.len());
                Header { name: Span { off: no as u32, len: ((c[1] as usize) % (data.len() - no + 1)) as u32 }, value: Span { off: vo as u32, len: ((c[3] as usize) % (data.len() - vo + 1)) as u32 } }
            }).collect();
            let _ = (validate_request_headers_strict(data, &raw, &cfg, None, data[0] & 1, None), validate_response_headers(data, &raw, &cfg, data[0] & 1, Some(100 + ((data[1] as u16) % 500))));
        }
    }
    fn pull<D>(dec: &mut D, data: &[u8], cap: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, SecureBodyError>, fin: impl FnOnce(&mut D) -> Result<(), SecureBodyError>) -> Result<(Vec<u8>, Vec<u8>, usize), SecureBodyError> {
        let (mut pos, mut avail, mut body) = (0, cap.min(data.len()), Vec::new());
        loop {
            match step(dec, &data[pos..avail])? {
                Step::Data { data: c, consumed } => { body.extend_from_slice(c); pos += consumed; }
                Step::End { trailers, consumed } => { fin(dec)?; return Ok((body, trailers.to_vec(), pos + consumed)); }
                Step::Incomplete { consumed } => { pos += consumed; if avail < data.len() { avail = (avail + cap).min(data.len()); } else if consumed == 0 || pos >= data.len() { return Err(SecureBodyError::Incomplete); } }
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
            Ok(InPlaceStep::Incomplete { .. }) => Err(SecureBodyError::Incomplete), Err(e) => Err(e),
        };
        for o in [pull(&mut d1, data, full, SecureChunkedDecoder::step, |d| d.finish_eof()), pull(&mut d2, data, 7, SecureChunkedDecoder::step, |d| d.finish_eof()), pull(&mut du, data, full, SecureBodyDecoder::step, |d| d.finish_eof()), ip_res, ips_res] { assert_eq!(eager, o); }
        if let Ok((sb, st, sc)) = eager {
            let mut nb = Vec::new(); let n = decode_chunked_with_trailers(data, &BodyConfig::default(), |s| nb.extend_from_slice(s)).unwrap();
            assert_eq!((nb, n.trailers, n.consumed), (sb, st.as_slice(), sc));
        }
        let (cl, mut cp, mut cd) = (data.len() as u64, SecureClDecoder::new(data.len() as u64, scfg).unwrap(), SecureCloseDelimitedDecoder::new(scfg));
        let (co, _, p) = pull(&mut cp, data, full, SecureClDecoder::step, |_| Ok(())).unwrap();
        assert_eq!((co.as_slice(), p), (decode_secure_cl(data, cl, &scfg).unwrap(), data.len()));
        let _ = (cd.step(data), cd.finish_eof());
        if let Ok(mut u) = SecureBodyDecoder::new(Framing::ContentLength(cl), scfg) { let _ = (u.step(data), u.reset(Framing::CloseDelimited), u.step(data), u.finish_eof()); }
    }
    fn fuzz_range(data: &[u8]) {
        let mut specs = [ByteRangeSpec::From(0); 16];
        let _ = parse_range_header(data);
        if let Ok(n) = parse_byte_ranges_into(data, &mut specs) {
            let total = data.first().map_or(0, |&b| (b as u64).wrapping_mul(17));
            let mut res = [ResolvedByteRange { start: 0, end: 0 }; 16];
            if let Ok(rn) = resolve_byte_ranges(&specs[..n], total, &mut res) {
                for r in &res[..rn] {
                    assert!(r.start <= r.end && r.end < total);
                    let mut fbuf = [0u8; 64];
                    let cr = r.content_range(Some(total));
                    assert_eq!(cr.format_into(&mut fbuf), Some(cr.to_string().as_str()));
                }
                let mut res2 = res;
                let cn = coalesce_byte_ranges(&mut res2[..rn]);
                for w in res2[..cn].windows(2) { assert!(w[0].end.saturating_add(1) < w[1].start); }
            }
            let _ = resolve_byte_ranges_coalesced(&specs[..n], total, 8, &mut res);
            let mut ubuf = [0u8; 64];
            let unsat = ContentRange::Unsatisfied { complete_len: total };
            assert_eq!(unsat.format_into(&mut ubuf), Some(unsat.to_string().as_str()));
        }
    }
    fn chk_slice_sink<E>(expected: &[u8], f: impl Fn(&mut marbhttp_header_secure::SliceSink<'_>) -> Result<usize, E>) {
        let mut exact = vec![0u8; expected.len()];
        let mut sink = marbhttp_header_secure::SliceSink::new(&mut exact);
        assert_eq!(f(&mut sink).ok(), Some(expected.len()));
        assert_eq!(sink.as_slice(), expected);
        if !expected.is_empty() {
            let mut short = vec![0u8; expected.len() - 1];
            let mut short_sink = marbhttp_header_secure::SliceSink::new(&mut short);
            assert!(f(&mut short_sink).is_err());
        }
    }
    fn fuzz_cond(data: &[u8]) {
        use marbhttp_header::cond::{if_match, if_none_match, parse_cache_control, parse_etag, parse_etag_list, parse_http_date, CacheControl, EntityTag, HttpDate};
        let d = parse_http_date(data);
        assert_eq!(d, HttpDate::parse(data));
        if let Ok(dt) = d {
            let mut buf29 = [0u8; 29];
            let s = dt.format_into(&mut buf29).unwrap();
            assert_eq!(s, dt.to_string());
            let rt = parse_http_date(s.as_bytes()).unwrap();
            assert_eq!((rt, rt.to_unix_secs()), (dt, dt.to_unix_secs()));
        }
        let e = parse_etag(data);
        assert_eq!(e, EntityTag::parse(data));
        if let Ok(et) = e {
            assert!(et.weak_eq(&et) && et.strong_eq(&et) == !et.weak);
            assert_eq!(if_match(data, Some(&et)), Ok(!et.weak));
            assert_eq!(if_none_match(data, Some(&et)), Ok(false));
        }
        let _ = (parse_etag_list(data).take(16).count(), if_match(data, None), if_none_match(data, None));
        let c = parse_cache_control(data);
        assert_eq!(c, CacheControl::parse(data));
        if let Ok(cc) = c { let mut m = cc; m.merge(cc); assert_eq!(m, cc); }
    }
    fn fuzz_bytesink_encoders(data: &[u8]) {
        use marbhttp_body::{BodyEncoder, ChunkedEncoder, ClEncoder};
        use marbhttp_body_secure::{SecureBodyEncoder, SecureChunkedEncoder};
        use marbhttp_header_secure::{encode_http1_request_head, encode_http1_response_head};
        let (fc, sc, scfg) = (BodyConfig::default(), SecureBodyConfig::default(), SecureConfig::default());
        let (p0, p1) = data.split_at(data.len() / 2);
        let (mut cw, mut ce) = (Vec::new(), ChunkedEncoder::new());
        if ce.write_chunk(p0, &mut cw).is_ok() && ce.write_chunk(p1, &mut cw).is_ok() && ce.finish(&mut cw).is_ok() {
            chk_slice_sink(&cw, |s| { let mut e = ChunkedEncoder::new(); Ok::<_, marbhttp_body::EncodeError>(e.write_chunk(p0, s)? + e.write_chunk(p1, s)? + e.finish(s)?) });
            let mut dec = Vec::new();
            let r = decode_chunked_with_trailers(&cw, &fc, |s| dec.extend_from_slice(s)).unwrap();
            assert_eq!((dec.as_slice(), r.consumed), (data, cw.len()));
        }
        let (mut sw, mut se) = (Vec::new(), SecureChunkedEncoder::new());
        if se.write_chunk(p0, &mut sw).is_ok() && se.write_chunk(p1, &mut sw).is_ok() && se.finish(&mut sw).is_ok() {
            chk_slice_sink(&sw, |s| { let mut e = SecureChunkedEncoder::new(); Ok::<_, marbhttp_body::EncodeError>(e.write_chunk(p0, s)? + e.write_chunk(p1, s)? + e.finish(s)?) });
            let mut dec = Vec::new();
            let r = decode_secure_chunked_with_trailers(&sw, &sc, |s| dec.extend_from_slice(s)).unwrap();
            assert_eq!((dec.as_slice(), r.consumed), (data, sw.len()));
        }
        let (mut clw, mut cle) = (Vec::new(), ClEncoder::new(data.len() as u64));
        if cle.write(data, &mut clw).is_ok() && cle.finish().is_ok() {
            chk_slice_sink(&clw, |s| { let mut e = ClEncoder::new(data.len() as u64); let w = e.write(data, s)?; e.finish()?; Ok::<_, marbhttp_body::EncodeError>(w) });
            assert_eq!(clw.as_slice(), data);
        }
        let (mut bw, mut sbw) = (Vec::new(), Vec::new());
        let (mut be, mut sbe) = (BodyEncoder::new(marbhttp_body::Framing::Chunked), SecureBodyEncoder::new(Framing::Chunked));
        if be.write(data, &mut bw).is_ok() && be.finish(&mut bw).is_ok() && sbe.write(data, &mut sbw).is_ok() && sbe.finish(&mut sbw).is_ok() { assert_eq!(bw, sbw); }
        let mut rw = Vec::new();
        let rh: [(&[u8], &[u8]); 2] = [(b"host", b"example.com"), (b"x-val", data)];
        if let Ok(n) = encode_http1_request_head(b"GET", b"/v", &rh, &scfg, &mut rw) {
            assert_eq!(n, rw.len());
            chk_slice_sink(&rw, |s| encode_http1_request_head(b"GET", b"/v", &rh, &scfg, s));
            let mut pr = Request::default();
            assert!(matches!(span::parse_request_secure_default(&rw, &mut pr), Ok(SecureStatus::Complete(o)) if o.consumed == rw.len()));
        }
        let mut sw2 = Vec::new();
        let sh: [(&[u8], &[u8]); 2] = [(b"content-length", b"0"), (b"x-val", data)];
        if let Ok(n) = encode_http1_response_head(200, &sh, &scfg, &mut sw2) {
            assert_eq!(n, sw2.len());
            chk_slice_sink(&sw2, |s| encode_http1_response_head(200, &sh, &scfg, s));
            let mut ps = Response::default();
            assert!(matches!(span::parse_response_secure_default(&sw2, &mut ps), Ok(SecureResponseStatus::Complete(o)) if o.consumed == sw2.len()));
        }
    }
    fn fuzz_framing_single_pass(data: &[u8]) {
        use marbhttp_body::{framing_from_request, framing_from_request_headers, framing_from_response, framing_from_response_headers, framing_from_span_headers, RequestMethod};
        use marbhttp_body_secure::{framing_from_secure_outcome, framing_from_secure_request_headers, framing_from_secure_response_headers, framing_from_secure_response_outcome};
        let (mut req, mut resp, cfg) = (Request::default(), Response::default(), SecureBodyConfig::default());
        if span::parse_request(data, &mut req).is_ok() {
            let f_req = framing_from_request(data, &req);
            assert_eq!(f_req, framing_from_span_headers(data, req.headers_slice(), req.version, marbhttp_body::Framing::NoBody));
            if let Ok(sh) = req.headers_iter(data).map(|(n, v)| core::str::from_utf8(n).map(|name| marbhttp_header::Header { name, value: v })).collect::<Result<Vec<_>, _>>() {
                assert_eq!(f_req, framing_from_request_headers(&sh, req.version));
            }
            let mut sreq = Request::default();
            if let Ok(SecureStatus::Complete(o)) = span::parse_request_secure_default(data, &mut sreq) {
                let fo = framing_from_secure_outcome(&o);
                assert_eq!(fo, framing_from_secure_request_headers(sreq.headers_iter(data), sreq.version, &cfg));
                if let Ok(sf) = fo { assert_eq!(f_req, Ok(sf)); }
            }
        }
        if span::parse_response(data, &mut resp).is_ok() {
            let sh = resp.headers_iter(data).map(|(n, v)| core::str::from_utf8(n).map(|name| marbhttp_header::Header { name, value: v })).collect::<Result<Vec<_>, _>>().ok();
            let mut sresp = Response::default();
            let sec = match span::parse_response_secure_default(data, &mut sresp) { Ok(SecureResponseStatus::Complete(o)) => Some(o), _ => None };
            for m in [RequestMethod::Other, RequestMethod::Head, RequestMethod::Connect] {
                let fr = framing_from_response(data, &resp, m);
                if let Some(h) = &sh { assert_eq!(fr, framing_from_response_headers(h, resp.version, resp.code, m)); }
                if let Some(o) = &sec {
                    let fo = framing_from_secure_response_outcome(o, m);
                    assert_eq!(fo, framing_from_secure_response_headers(sresp.headers_iter(data), sresp.version, sresp.code, m, &cfg));
                    if let Ok(sf) = fo { assert_eq!(fr, Ok(sf)); }
                }
            }
        }
    }
    fn fuzz_h2(data: &[u8]) {
        use marbhttp_h2::{detect_cleartext_protocol, encode_frame, parse_frame, validate_h2_request, validate_h2_response, validate_h2_trailers, FrameHeader, H2Config, H2Connection, HeaderBlockScratch, HpackDecoder, HpackEncoder, MIN_MAX_FRAME_SIZE};
        let _ = (detect_cleartext_protocol(data), H2Connection::from_h2c_upgrade(H2Config::new(), data));
        if let Ok(h) = FrameHeader::decode(data) {
            let mut out = [0u8; 9];
            h.encode(&mut out).unwrap();
            assert_eq!((&out[..5], out[5] & 0x7f, &out[6..]), (&data[..5], data[5] & 0x7f, &data[6..9]));
        }
        let pf = parse_frame(data, MIN_MAX_FRAME_SIZE);
        if let Ok((ref f, c)) = pf {
            assert!(c >= 9 && c <= data.len());
            let mut enc = Vec::new();
            if encode_frame(f, &mut enc).is_ok() {
                chk_slice_sink(&enc, |s| encode_frame(f, s));
                assert_eq!(parse_frame(&enc, MIN_MAX_FRAME_SIZE).unwrap(), (*f, enc.len()));
            }
        }
        let (mut dec, mut sc, cfg) = (HpackDecoder::default(), HeaderBlockScratch::new(), SecureConfig::new());
        if dec.decode_into(data, &mut sc, 65_536).is_ok() {
            let _ = (validate_h2_request(&sc, &cfg), validate_h2_response(&sc, &cfg), validate_h2_trailers(&sc, &cfg));
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = sc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
            let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            let (mut enc, mut eb, mut dec2, mut sc2) = (HpackEncoder::default(), Vec::new(), HpackDecoder::default(), HeaderBlockScratch::new());
            enc.encode_into(&refs, &mut eb);
            dec2.decode_into(&eb, &mut sc2, 65_536).unwrap();
            let rt: Vec<(Vec<u8>, Vec<u8>)> = sc2.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
            assert_eq!(pairs, rt);
        }
        let _ = (H2Connection::new(H2Config::new()).feed_frame(data), H2Connection::new_client(H2Config::new()).feed_frame(data));
    }
    fn fuzz_h3(data: &[u8]) {
        use marbhttp_h3::{decode_h3_datagram, decode_varint, encode_h3_datagram, encode_h3_frame, encode_quic_packet_header, encode_varint, parse_h3_frame, parse_quic_packet_header, validate_h3_request, validate_h3_response, validate_h3_trailers, H3Config, H3Connection, QpackDecoder, QpackEncoder, QpackScratch, UniStreamType};
        if let Ok((v, n)) = decode_varint(data) {
            let mut tmp = [0u8; 8];
            let m = encode_varint(v, &mut tmp).unwrap();
            assert!(m <= n && decode_varint(&tmp[..m]).unwrap() == (v, m));
        }
        if let Ok((ust, n)) = UniStreamType::decode(data) {
            assert!(n <= data.len());
            let mut uenc = Vec::new();
            ust.encode(&mut uenc).unwrap();
            chk_slice_sink(&uenc, |s| ust.encode(s));
            assert_eq!(UniStreamType::decode(&uenc).unwrap(), (ust, uenc.len()));
        }
        if let Ok((sid, payload)) = decode_h3_datagram(data) {
            let mut denc = Vec::new();
            if encode_h3_datagram(sid, payload, &mut denc).is_ok() {
                chk_slice_sink(&denc, |s| encode_h3_datagram(sid, payload, s));
                assert_eq!(decode_h3_datagram(&denc).unwrap(), (sid, payload));
            }
        }
        if let Ok((qh, n)) = parse_quic_packet_header(data, 8) {
            assert!(n <= data.len());
            let mut qenc = Vec::new();
            if encode_quic_packet_header(&qh, &mut qenc).is_ok() {
                chk_slice_sink(&qenc, |s| encode_quic_packet_header(&qh, s));
                assert_eq!(parse_quic_packet_header(&qenc, 8).unwrap(), (qh, qenc.len()));
            }
        }
        if let Ok((ref f, c)) = parse_h3_frame(data, 65_536) {
            assert!(c > 0 && c <= data.len());
            let mut enc = Vec::new();
            if encode_h3_frame(f, &mut enc).is_ok() {
                chk_slice_sink(&enc, |s| encode_h3_frame(f, s));
                assert_eq!(parse_h3_frame(&enc, 65_536).unwrap(), (*f, enc.len()));
            }
        }
        let _ = QpackDecoder::new(4096, 0).feed_encoder_stream(data);
        let (mut dec, mut sc, cfg) = (QpackDecoder::new(4096, 0), QpackScratch::new(), SecureConfig::new());
        if dec.decode_field_section(data, &mut sc, 65_536).is_ok() {
            let _ = (validate_h3_request(&sc, &cfg), validate_h3_response(&sc, &cfg), validate_h3_trailers(&sc, &cfg));
            let b = sc.buffer();
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = sc.headers().iter().map(|h| (h.name.as_slice(b).to_vec(), h.value.as_slice(b).to_vec())).collect();
            let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
            let (mut eb, mut dec2, mut sc2) = (Vec::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
            QpackEncoder::new(0, true).encode_field_section(&refs, &mut eb, None);
            dec2.decode_field_section(&eb, &mut sc2, 65_536).unwrap();
            let b2 = sc2.buffer();
            let rt: Vec<(Vec<u8>, Vec<u8>)> = sc2.headers().iter().map(|h| (h.name.as_slice(b2).to_vec(), h.value.as_slice(b2).to_vec())).collect();
            assert_eq!(pairs, rt);
        }
        let _ = (H3Connection::new(H3Config::new()).feed_control_frame(data), H3Connection::new_established(H3Config::new()).feed_request_frame(0, data, true), H3Connection::new_client_established(H3Config::new()).feed_response_frame(0, data, true));
    }
    const MODES: [fn(&[u8]); 16] = [fuzz_parse_request, fuzz_parse_request_secure, fuzz_parse_request_resume, fuzz_parse_head_lazy, fuzz_parse_chunk_size, fuzz_parse_headers, fuzz_parse_response, fuzz_parse_response_resume, fuzz_validate_headers_secure, fuzz_decode_body_secure, fuzz_range, fuzz_cond, fuzz_bytesink_encoders, fuzz_framing_single_pass, fuzz_h2, fuzz_h3];
}

fuzz_target!(|data: &[u8]| {
    if let Some((&sel, rest)) = data.split_first() {
        MODES[(sel as usize) % MODES.len()](rest);
    }
});
