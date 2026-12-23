#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_body::{decode_chunked_with_trailers, BodyConfig};
use marbhttp_body_secure::*;

fn pull(data: &[u8], cap: usize, mut f: impl FnMut(&[u8]) -> Result<Step<'_>, SecureBodyError>, fin: impl FnOnce() -> Result<(), SecureBodyError>) -> Result<(Vec<u8>, Vec<u8>, usize), SecureBodyError> {
    let (mut pos, mut avail, mut body) = (0, cap.min(data.len()), Vec::new());
    loop {
        match f(&data[pos..avail])? {
            Step::Data { data: c, consumed } => {
                body.extend_from_slice(c);
                pos += consumed;
            }
            Step::End { trailers, consumed } => {
                fin()?;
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

fuzz_target!(|data: &[u8]| {
    let (scfg, full, mut eb, mut ip, mut ips) = (SecureBodyConfig::default(), data.len().max(1), Vec::new(), data.to_vec(), data.to_vec());
    let eager = decode_secure_chunked_with_trailers(data, &scfg, |s| eb.extend_from_slice(s)).map(|d| (eb, d.trailers.to_vec(), d.consumed));
    let (mut d1, mut d2, mut du) = (SecureChunkedDecoder::new(scfg), SecureChunkedDecoder::new(scfg), SecureBodyDecoder::new(SecureFraming::Chunked, scfg).unwrap());
    let ip_res = decode_secure_chunked_in_place(&mut ip, &scfg).map(|d| (d.body(&ip).to_vec(), d.trailers(&ip).to_vec(), d.consumed));
    let ips_res = match SecureInPlaceChunkedDecoder::new(scfg).step(&mut ips) {
        Ok(InPlaceStep::End { written, consumed, trailers_start, trailers_end }) => Ok((ips[..written].to_vec(), ips[trailers_start..trailers_end].to_vec(), consumed)),
        Ok(InPlaceStep::Incomplete { .. }) => Err(SecureBodyError::Incomplete),
        Err(e) => Err(e),
    };
    for o in [pull(data, full, |s| d1.step(s), || d1.finish_eof()), pull(data, 7, |s| d2.step(s), || d2.finish_eof()), pull(data, full, |s| du.step(s), || du.finish_eof()), ip_res, ips_res] {
        assert_eq!(eager, o);
    }
    if let Ok((sb, st, sc)) = eager {
        let mut nb = Vec::new();
        let n = decode_chunked_with_trailers(data, &BodyConfig::default(), |s| nb.extend_from_slice(s)).unwrap();
        assert_eq!((nb, n.trailers, n.consumed), (sb, st.as_slice(), sc));
    }
    let (cl, mut cp, mut co, mut p) = (data.len() as u64, SecureClDecoder::new(data.len() as u64, scfg).unwrap(), Vec::new(), 0);
    let ce = decode_secure_cl(data, cl, &scfg).unwrap();
    loop {
        match cp.step(&data[p..]).unwrap() {
            Step::Data { data: c, consumed } => {
                co.extend_from_slice(c);
                p += consumed;
            }
            Step::End { consumed, .. } => {
                p += consumed;
                break;
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete"),
        }
    }
    assert_eq!((co.as_slice(), p), (ce, data.len()));
    let mut cd = SecureCloseDelimitedDecoder::new(scfg);
    let _ = (cd.step(data), cd.finish_eof());
    if let Ok(mut u) = SecureBodyDecoder::new(SecureFraming::ContentLength(cl), scfg) {
        let _ = (u.step(data), u.reset(SecureFraming::CloseDelimited), u.step(data), u.finish_eof());
    }
});
